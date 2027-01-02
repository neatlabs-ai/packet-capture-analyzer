"""Run with: python -m unittest discover -s tests"""
import gzip
import http.client
import io
import json
import os
import random
import struct
import sys
import tempfile
import threading
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import packet_capture_analyzer as pca                                     # noqa: E402

PC, SRV, OUT = "10.0.0.5", "10.0.0.9", "203.0.113.7"
T0 = 1_700_000_000.0


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.m = pca.Maker(1)

    def tearDown(self):
        self.dir.cleanup()

    def path(self, name="t.pcap"):
        return os.path.join(self.dir.name, name)

    def run_it(self, **kw):
        return pca.analyze(self.m.write(self.path()), **kw)

    def cats(self, r, sev=None):
        return {f["category"] for f in r["findings"] if sev is None or f["severity"] in sev}


class Detections(Base):
    def test_sample_finds_every_planted_problem(self):
        r = pca.analyze(pca.make_demo(self.path()))
        self.assertLessEqual({"ntlm_out", "dns_tunnel", "exe", "beacon", "scan", "creds", "snmp", "script_ua"}, self.cats(r))
        self.assertEqual(r["verdict"]["level"], "CRITICAL")

    def test_normal_office_traffic_raises_nothing(self):
        for seed in range(6):
            self.m = pca.Maker(seed)
            pca.make_normal(self.m, T0, 20)
            self.assertEqual(self.run_it()["findings"], [], "seed %d" % seed)

    def test_beacon_with_jitter_is_found_and_random_is_not(self):
        for jitter, want in ((0, True), (3, True), (45, False)):
            self.m = pca.Maker(3)
            t = T0
            for _ in range(40):
                self.m.talk(t, PC, OUT, 443, [(True, b"x" * 50), (False, b"y" * 50)])
                t += 60 + self.m.rng.uniform(-jitter, jitter)
            self.assertEqual("beacon" in self.cats(self.run_it()), want, "jitter %s" % jitter)

    def test_beacon_survives_one_missed_check_in(self):
        for i in range(30):
            if i != 11:
                self.m.talk(T0 + 60 * i, PC, OUT, 8443, [(True, b"x" * 50), (False, b"y" * 50)])
        self.assertIn("beacon", self.cats(self.run_it()))

    def test_time_sync_and_internal_polling_are_not_beacons(self):
        for i in range(40):
            self.m.udp(T0 + 64 * i, PC, 123, OUT, 123, b"\x23" + bytes(47))
            self.m.talk(T0 + 60 * i, PC, SRV, 9100, [(True, b"GET"), (False, b"ok")])
        self.assertEqual(self.run_it()["findings"], [])

    def test_visiting_many_web_sites_is_not_a_scan(self):
        for i in range(60):
            self.m.talk(T0 + i * .7, PC, "198.51.100.%d" % (i + 1), 443, [(True, pca.client_hello("s%d.example" % i)), (False, pca.server_hello())])
        self.assertEqual(self.run_it()["findings"], [])

    def test_sweep_is_found(self):
        for i in range(40):
            self.m.tcp(T0 + i * .01, PC, 50000, "10.0.1.%d" % (i + 1), 445, 1, 0, pca.SYN)
        self.assertIn("scan", self.cats(self.run_it()))

    def test_ordinary_fragments_are_fine_but_conflicting_ones_are_not(self):
        def frag(ident, off, data, more):
            s, d = bytes([10, 0, 0, 5]), bytes([10, 0, 0, 9])
            h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), ident, (0x2000 if more else 0) | off // 8, 64, 17, 0, s, d)
            self.m.raw(T0, bytes(12) + b"\x08\0" + h + data)
        udp = struct.pack("!HHHH", 5000, 6000, 3008, 0) + bytes(range(256)) * 12
        for i in range(50):
            frag(i, 0, udp[:1480], True)
            frag(i, 1480, udp[1480:2960], True)
            frag(i, 2960, udp[2960:], False)
        r = self.run_it()
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["capture"]["connections"], 1)
        frag(99, 0, b"A" * 80, True)
        frag(99, 40, b"B" * 80, False)
        self.assertIn("frag", self.cats(self.run_it()))

    def test_passwords_are_found_and_hidden_by_default(self):
        self.m.talk(T0, PC, OUT, 80, [(True, b"GET / HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic Ym9iOlMzY3JldCE=\r\n\r\n")])
        self.m.talk(T0 + 1, PC, OUT, 80, [(True, b"POST /login HTTP/1.1\r\nHost: b.example\r\nContent-Length: 30\r\n\r\n"), (True, b"username=amy&password=S3cret%21")])
        self.m.talk(T0 + 2, PC, SRV, 21, [(True, b"USER joe\r\n"), (True, b"PASS S3cret!\r\n")])
        self.m.talk(T0 + 3, PC, SRV, 110, [(True, b"USER joe\r\n"), (True, b"PASS S3cret!\r\n")])
        self.m.talk(T0 + 4, PC, SRV, 143, [(True, b'a1 LOGIN kim "S3cret!"\r\n')])
        self.m.talk(T0 + 5, PC, SRV, 587, [(True, b"AUTH LOGIN\r\n"), (False, b"334 VXNlcm5hbWU6\r\n"), (True, b"a2lt\r\n"), (True, b"UzNjcmV0IQ==\r\n")])
        self.m.talk(T0 + 6, PC, SRV, 389, [(True, bytes.fromhex("3019020101601402010304076375636e3d616480065333") + b"cret")])
        self.m.talk(T0 + 7, PC, OUT, 80, [(True, b"GET /x?user=z&password=S3cret! HTTP/1.1\r\nHost: c.example\r\n\r\n")])
        p = self.m.write(self.path())
        r = pca.analyze(p)
        self.assertGreaterEqual(sum(f["category"] == "creds" for f in r["findings"]), 7)
        self.assertIn("ldap", self.cats(r))
        for text in (json.dumps(r), pca.render_report(r)):
            self.assertNotIn("S3cret", text)
        self.assertIn("S3cret!", json.dumps(pca.analyze(p, show_secrets=True)))

    def test_anonymous_ftp_is_not_a_leak(self):
        self.m.talk(T0, PC, SRV, 21, [(True, b"USER anonymous\r\n"), (True, b"PASS me@here\r\n")])
        self.assertEqual(self.run_it()["findings"], [])

    def test_windows_hash_leak_and_ntlmv1(self):
        self.m.talk(T0, PC, OUT, 445, [(True, pca.ntlm_auth("amy", "CORP"))])
        self.m.talk(T0, PC, SRV, 445, [(True, pca.ntlm_auth("bob", "CORP", 24))])
        self.m.talk(T0, PC, "10.0.0.8", 445, [(True, pca.ntlm_auth("cat", "CORP"))])
        r = self.run_it()
        self.assertEqual(sorted(f["category"] for f in r["findings"]), ["ntlm1", "ntlm_out"])
        self.assertNotIn("5555555555", json.dumps(r))

    def test_name_poisoning(self):
        for i, n in enumerate(["printer", "wpad", "fileshare", "intranet", "hr"]):
            self.m.dns(T0 + i, PC, n, "10.0.0.66", server="10.0.0.66", port=5355)
        self.assertIn("llmnr", self.cats(self.run_it(), ["CRITICAL"]))

    def test_arp_conflict(self):
        def arp(t, mac):
            self.m.raw(t, b"\xff" * 6 + mac + b"\x08\x06\0\x01\x08\0\x06\x04\0\x02" + mac + bytes([10, 0, 0, 1]) + bytes(6) + bytes([10, 0, 0, 5]))
        for i in range(4):
            arp(T0 + i, b"\x02\0\0\0\0\x01")
        self.assertEqual(self.run_it()["findings"], [])
        for i in range(4):
            arp(T0 + i + .5, b"\x02\0\0\0\0\x66")
        self.assertIn("arp", self.cats(self.run_it(), ["HIGH"]))

    def test_ping_filler_is_fine_but_changing_data_is_not(self):
        def ping(i, body):
            self.m.ip(T0 + i, PC, OUT, 1, b"\x08\0\0\0\0\x01" + struct.pack("!H", i) + body)
        for i in range(60):
            ping(i, struct.pack("!QQ", i, i * 7) + bytes(range(16, 56)))
        self.assertEqual(self.run_it()["findings"], [])
        for i in range(60):
            ping(i, bytes(self.m.rng.randrange(256) for _ in range(200)))
        self.assertIn("icmp_tunnel", self.cats(self.run_it()))

    def test_upload_brute_force_and_lateral_movement(self):
        self.m.talk(T0, PC, OUT, 443, [(True, b"\x17" * (11 << 20))])
        for i in range(30):
            self.m.talk(T0 + i * 2, PC, SRV, 22, [(False, b"SSH-2.0-x\r\n"), (True, b"SSH-2.0-y\r\n")])
        for i in range(12):
            self.m.talk(T0 + i * 5, "10.0.0.77", "10.0.2.%d" % (i + 1), 3389, [(True, b"\x03\0\0\x0b"), (False, b"\x03\0\0\x0b")])
        self.assertLessEqual({"exfil", "brute", "lateral"}, self.cats(self.run_it()))

    def test_flood(self):
        for i in range(900):
            self.m.tcp(T0 + i * .002, "198.51.%d.%d" % (i % 200, i % 250 + 1), 1024 + i, SRV, 80, i, 0, pca.SYN)
        self.assertIn("syn_flood", self.cats(self.run_it()))

    def test_outdated_encryption(self):
        self.m.talk(T0, PC, SRV, 443, [(True, pca.client_hello("old.example")), (False, pca.server_hello(0x0301))])
        self.assertIn("old_tls", self.cats(self.run_it()))

    def test_watch_list(self):
        self.m.dns(T0, PC, "evil.bad.example", "203.0.113.9")
        self.m.talk(T0 + 1, PC, OUT, 443, [(True, pca.client_hello("x.example"))])
        w = self.path("w.txt")
        with open(w, "w") as f:
            f.write("# notes\n203.0.113[.]7, old incident\nhxxp://bad.example/path\n")
        r = self.run_it(watchlist=pca.load_watchlist(w))
        self.assertEqual(sum(f["category"] == "ioc" for f in r["findings"]), 2)


class Tls(Base):
    def test_ja4_matches_the_published_example(self):
        _, body = pca.tls_message(pca.client_hello("a.example"))
        self.assertEqual(pca.parse_client_hello(body)["ja4"], "t13d1516h2_8daaf6152771_e5627efa2ab1")

    def test_large_greeting_split_and_out_of_order(self):
        hello = pca.client_hello("split.example", pq=True)
        self.assertGreater(len(hello), 1400)
        self.m.talk(T0, PC, OUT, 443, [(True, hello), (False, pca.server_hello(pq=True))], mss=300)
        data = [i for i, (_, d) in enumerate(self.m.pk) if b"\x5a" * 50 in d or hello[:20] in d]
        times = [self.m.pk[i][0] for i in data]
        for i, t in zip(data, reversed(times)):
            self.m.pk[i] = (t, self.m.pk[i][1])
        r = self.run_it()
        self.assertEqual(r["tls"][0]["name"], "split.example")
        self.assertEqual(r["tls"][0]["post_quantum"], "X25519MLKEM768")


class Files(Base):
    def frames(self):
        self.m.dns(T0, PC, "a.example", OUT)
        return self.m.pk

    def test_every_container_reads_the_same(self):
        pk = self.frames()
        made = {}
        for e, magic, res in (("<", 0xA1B2C3D4, 1e6), (">", 0xA1B2C3D4, 1e6), ("<", 0xA1B23C4D, 1e9), (">", 0xA1B23C4D, 1e9)):
            b = struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
            for t, d in pk:
                b += struct.pack(e + "IIII", int(t), round(t % 1 * res), len(d), len(d)) + d
            made["pcap%s%x" % (e, magic)] = b
        for e in "<>":
            def blk(t, body):
                body += bytes(-len(body) % 4)
                return struct.pack(e + "II", t, len(body) + 12) + body + struct.pack(e + "I", len(body) + 12)
            b = blk(0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1)) + blk(1, struct.pack(e + "HHI", 1, 0, 0) + struct.pack(e + "HHB3xHH", 9, 1, 9, 0, 0))
            for t, d in pk:
                n = int(round(t * 1e6)) * 1000
                b += blk(6, struct.pack(e + "IIIII", 0, n >> 32, n & 0xFFFFFFFF, len(d), len(d)) + d)
            made["pcapng" + e] = b + blk(0xBAD, b"unknown block")
        made["gzip"] = gzip.compress(made["pcapng<"])
        for name, b in made.items():
            p = self.path("x")
            with open(p, "wb") as f:
                f.write(b)
            r = pca.analyze(p)
            self.assertEqual((r["capture"]["packets"], r["dns"][0]["name"], r["warnings"]), (2, "a.example", []), name)
            self.assertAlmostEqual(r["capture"]["start_ts"], T0, 3, name)

    def test_wrong_files_get_a_clear_message(self):
        for b, word in ((b"", "empty"), (b"No.,Time,Source\n1,0.0,x\n", "text file"), (b"\x89PNG\r\n\x1a\n" + bytes(300), "not a pcap"),
                        (b"\xd4\xc3\xb2\xa1", "incomplete"), (struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1), "no packets")):
            p = self.path("x")
            with open(p, "wb") as f:
                f.write(b)
            with self.assertRaises(pca.CaptureError) as c:
                pca.analyze(p)
            self.assertIn(word, str(c.exception))

    def test_cut_short_file_still_reports(self):
        p = pca.make_demo(self.path())
        with open(p, "rb") as f:
            b = f.read()
        for blob in (b[:len(b) // 2 + 7], gzip.compress(b)[:60000]):
            with open(p, "wb") as f:
                f.write(blob)
            r = pca.analyze(p)
            self.assertGreater(r["capture"]["packets"], 50)
            self.assertEqual(len(r["warnings"]), 1)

    def test_damaged_bytes_never_crash(self):
        p = pca.make_demo(self.path())
        with open(p, "rb") as f:
            good = f.read()[:400000]
        rng = random.Random(5)
        for _ in range(40):
            b = bytearray(good)
            for _ in range(rng.choice((20, 400, 5000))):
                b[rng.randrange(24, len(b))] = rng.randrange(256)
            with open(p, "wb") as f:
                f.write(b)
            pca.render_report(pca.analyze(p))

    def test_random_packets_never_crash(self):
        rng = random.Random(9)
        for link in (0, 1, 12, 101, 113, 276, 228, 229, 105):
            for _ in range(1500):
                d = bytearray(rng.randbytes(rng.randrange(0, 120)) if hasattr(rng, "randbytes") else os.urandom(rng.randrange(0, 120)))
                if len(d) > 40:
                    d[0] = rng.choice((0x45, 0x60, d[0]))
                    d[12:14] = rng.choice((b"\x08\0", b"\x86\xdd", b"\x08\x06", b"\x81\0", b"\x88\x47"))
                    d[14] = rng.choice((0x45, 0x60))
                    d[23] = rng.choice((1, 4, 6, 17, 41, 47))
                pca.decode(0, link, bytes(d), len(d))


class Output(Base):
    def test_hostile_text_cannot_run_in_the_report(self):
        x = b"<script>alert(1)</script>"
        self.m.talk(T0, PC, OUT, 80, [(True, b"GET /" + x + b" HTTP/1.1\r\nHost: " + x + b"\r\nUser-Agent: powershell" + x + b"\r\n\r\n")])
        self.m.talk(T0, PC, SRV, 21, [(True, b"USER '\"><img src=x onerror=alert(1)>\r\n"), (True, b"PASS abcd\r\n")])
        h = pca.render_report(self.run_it())
        self.assertNotIn("<script>alert", h)
        self.assertNotIn("<img", h)
        self.assertIn("Content-Security-Policy", h)

    def test_csv_cannot_carry_formulas(self):
        self.m.talk(T0, PC, OUT, 80, [(True, b"GET /x HTTP/1.1\r\nHost: =cmd|calc\r\nUser-Agent: +1\r\n\r\n")])
        pca.write_csv(self.run_it(), self.path("csv"))
        with open(os.path.join(self.path("csv"), "http.csv"), encoding="utf-8-sig") as f:
            row = f.read().splitlines()[1]
        self.assertIn("'=cmd", row)
        self.assertIn("'+1", row)

    def test_stix(self):
        s = pca.to_stix(pca.analyze(pca.make_demo(self.path())))
        pats = [o["pattern"] for o in s["objects"] if o["type"] == "indicator"]
        self.assertIn("[ipv4-addr:value = '203.0.113.50']", pats)
        self.assertTrue(all("10.20." not in p for p in pats))

    def test_command_line(self):
        old = os.getcwd()
        os.chdir(self.dir.name)
        try:
            with redirect_stdout(io.StringIO()) as o, redirect_stderr(io.StringIO()):
                self.assertEqual(pca.main(["--demo", "--fail-on", "high", "--csv", "c", "--stix", "s.json"]), 2)
                self.assertTrue(os.path.exists("sample_capture.pcap_report.html") and os.path.exists("s.json"))
                self.assertEqual(pca.main(["missing.pcap"]), 1)
                o.truncate(0), o.seek(0)
                self.assertEqual(pca.main(["sample_capture.pcap", "--json"]), 0)
                self.assertEqual(json.loads(o.getvalue())["version"], pca.__version__)
        finally:
            os.chdir(old)


class OldFlags(Base):
    def test_v1_command_lines_still_work(self):
        out = os.path.join(self.dir.name, "out")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(pca.main(["-d", "-o", out]), 0)
        self.assertEqual(sorted(os.listdir(out)), ["sample_capture.pcap", "sample_capture.pcap_report.html"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(pca.main([os.path.join(out, "sample_capture.pcap"), "-j", "--no-report"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())["findings"]), 8)


class App(Base):
    def setUp(self):
        super().setUp()
        self.srv, self.url = pca.make_server()
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.token = self.url.rstrip("/").split("/")[-1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def ask(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=60)
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        out = r.status, r.read()
        c.close()
        return out

    def test_full_visit(self):
        t, h = "/" + self.token, {"X-Token": self.token}
        self.assertEqual(self.ask("GET", t + "/")[0], 200)
        with open(pca.make_demo(self.path()), "rb") as f:
            code, b = self.ask("POST", t + "/analyze", f.read(), dict(h, **{"X-Options": "%7B%22name%22%3A%22my%20cap.pcap%22%7D"}))
        self.assertEqual(code, 200)
        i = json.loads(b)["id"]
        self.assertIn(b"Act on this now", self.ask("GET", "%s/%s/report" % (t, i))[1])
        self.assertIn("findings.csv", zipfile.ZipFile(io.BytesIO(self.ask("GET", "%s/%s/csv" % (t, i))[1])).namelist())
        for k in ("json", "stix", "save"):
            self.assertEqual(self.ask("GET", "%s/%s/%s" % (t, i, k))[0], 200)
        code, b = self.ask("POST", t + "/analyze", b"hello, not a capture", h)
        self.assertIn("text file", json.loads(b)["error"])
        self.ask("DELETE", "%s/%s" % (t, i), headers=h)
        self.assertEqual(self.ask("GET", "%s/%s/report" % (t, i))[0], 404)

    def test_other_web_sites_cannot_reach_it(self):
        t = "/" + self.token
        self.assertEqual(self.srv.server_address[0], "127.0.0.1")
        self.assertEqual(self.ask("GET", "/")[0], 403)
        self.assertEqual(self.ask("GET", "/wrong/")[0], 403)
        self.assertEqual(self.ask("GET", t + "/", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.ask("POST", t + "/analyze", b"")[0], 403)


if __name__ == "__main__":
    unittest.main()
