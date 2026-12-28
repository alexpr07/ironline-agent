package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestMailAbuseThresholds(t *testing.T) {
	const auth = "postfix/submission/smtpd[123]: warning: unknown[8.8.4.4]: SASL LOGIN authentication failed: fixture"
	const reject = "postfix/smtpd[456]: NOQUEUE: reject: RCPT from unknown[8.8.4.4]: 554 fixture"
	const bounce = "postfix/smtp[789]: TEST123: to=<fixture@example.test>, relay=mx.example[8.8.4.4]:25, delay=1, status=bounced (fixture)"
	packet, _ := parseSample("ironline:v1:out DST=8.8.4.4 PROTO=TCP DPT=587")
	burst, ok := smtpSighting(packet)
	if !ok {
		t.Fatal("SMTP sample was not recognized")
	}
	a, ao := logSighting(mailLog, auth)
	r, ro := logSighting(mailLog, reject)
	b, bo := logSighting(mailLog, bounce)
	if !ao || !ro || !bo {
		t.Fatal("mail log fixtures were not recognized")
	}
	start := time.Now()
	for _, test := range []struct {
		hit         sighting
		signal, dir string
		threshold   int
		fast        bool
	}{{a, "auth", "in", 8, true}, {r, "reject", "in", 20, true}, {b, "bounce", "out", 20, false}, {burst, "burst", "out", 25, true}} {
		tracker := make(defenseTracker)
		for i := 1; i <= test.threshold; i++ {
			event, fast, fired := tracker.observe(test.hit, start.Add(time.Duration(i)*500*time.Millisecond))
			if fired != (i == test.threshold) {
				t.Fatalf("%s fired at the wrong threshold %d", test.signal, i)
			}
			if fired && (fast != test.fast || event.direction() != test.dir || event.Kind != "mail-spam-burst" ||
				event.Signal != test.signal || event.Count != test.threshold) {
				t.Fatalf("invalid SMTP observation: %+v", event)
			}
		}
		if _, _, fired := tracker.observe(test.hit, start.Add(16*time.Second)); fired {
			t.Fatal("old sample window must not contribute")
		}
	}
	if _, ok := logSighting(mailLog, "postfix/smtpd[123]: warning: local[127.0.0.1]: SASL LOGIN authentication failed"); ok {
		t.Fatal("loopback should be exempt")
	}
	p := profile{mode: "enforce", local: []netip.Prefix{netip.MustParsePrefix("8.8.4.0/24")}}
	if p.accepts(a.event) || p.accepts(burst.event) {
		t.Fatal("allowlist should protect mail peers in both directions")
	}
}
