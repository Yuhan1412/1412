package main

import (
	"bytes"
	"compress/gzip"
	"crypto/x509"
	"encoding/asn1"
	"math"
	"testing"
)

func testLocation(lat, lon float64, acc int) []byte {
	var b []byte
	b = appendVarintField(b, 1, uint64(int64(math.Floor(lat*1e8+0.5))))
	b = appendVarintField(b, 2, uint64(int64(math.Floor(lon*1e8+0.5))))
	b = appendVarintField(b, 3, uint64(acc))
	return b
}

func testWiFiEntry(mac string, locs ...[]byte) []byte {
	var b []byte
	b = appendBytesField(b, 1, 2, []byte(mac))
	for _, loc := range locs {
		b = appendBytesField(b, 2, 2, loc)
	}
	return b
}

func testCellEntry(locs ...[]byte) []byte {
	var b []byte
	for _, loc := range locs {
		b = appendBytesField(b, 5, 2, loc)
	}
	return b
}

func testPayload(wifi, cellA, cellB []byte) []byte {
	var b []byte
	if wifi != nil {
		b = appendBytesField(b, 2, 2, wifi)
	}
	if cellA != nil {
		b = appendBytesField(b, 22, 2, cellA)
	}
	if cellB != nil {
		b = appendBytesField(b, 24, 2, cellB)
	}
	return b
}

func testFrame(prefix, payload, suffix []byte) []byte {
	out := append([]byte{}, prefix...)
	hdr := make([]byte, 8)
	for i := range hdr {
		hdr[i] = byte(0xa0 + i)
	}
	out = append(out, hdr...)
	out = append(out, byte(len(payload)>>8), byte(len(payload)))
	out = append(out, payload...)
	out = append(out, suffix...)
	return out
}

func gzipBytes(t *testing.T, in []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(in); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func decodeLocationFields(t *testing.T, loc []byte) (lat, lon float64, acc int, ok bool) {
	t.Helper()
	fields, err := parseProtobuf(loc)
	if err != nil {
		t.Fatalf("parse location: %v", err)
	}
	var haveLat, haveLon, haveAcc bool
	for _, f := range fields {
		switch {
		case f.fieldNo == 1 && f.wireType == 0:
			lat = float64(int64(f.num)) / 1e8
			haveLat = true
		case f.fieldNo == 2 && f.wireType == 0:
			lon = float64(int64(f.num)) / 1e8
			haveLon = true
		case f.fieldNo == 3 && f.wireType == 0:
			acc = int(int64(f.num))
			haveAcc = true
		}
	}
	return lat, lon, acc, haveLat && haveLon && haveAcc
}

// decodeFrameLocations extracts every location contained in the first Wi-Fi
// entry (field 2) and the first cell entry (field 22/24) of a frame payload.
func decodeFrameLocations(t *testing.T, body []byte, off int) (wifiLocs [][3]float64, cellLocs [][3]float64) {
	t.Helper()
	n := int(body[off+8])<<8 | int(body[off+9])
	payload := body[off+10 : off+10+n]
	fields, err := parseProtobuf(payload)
	if err != nil {
		t.Fatalf("parse frame payload: %v", err)
	}
	for _, f := range fields {
		if f.wireType != 2 {
			continue
		}
		switch f.fieldNo {
		case 2:
			entry, err := parseProtobuf(f.value)
			if err != nil {
				t.Fatalf("parse wifi entry: %v", err)
			}
			for _, ef := range entry {
				if ef.fieldNo == 2 && ef.wireType == 2 {
					lat, lon, acc, ok := decodeLocationFields(t, ef.value)
					if !ok {
						t.Fatalf("wifi location missing fields")
					}
					wifiLocs = append(wifiLocs, [3]float64{lat, lon, float64(acc)})
				}
			}
		case 22, 24:
			entry, err := parseProtobuf(f.value)
			if err != nil {
				t.Fatalf("parse cell entry: %v", err)
			}
			for _, ef := range entry {
				if ef.fieldNo == 5 && ef.wireType == 2 {
					lat, lon, acc, ok := decodeLocationFields(t, ef.value)
					if !ok {
						t.Fatalf("cell location missing fields")
					}
					cellLocs = append(cellLocs, [3]float64{lat, lon, float64(acc)})
				}
			}
		}
	}
	return wifiLocs, cellLocs
}

func approx(a, b float64) bool { return math.Abs(a-b) <= 1e-7 }

func TestPatchRelocWiFiFrame(t *testing.T) {
	loc := testLocation(10.5, 20.25, 100)
	wifi := testWiFiEntry("aa:bb:cc:dd:ee:ff", loc)
	payload := testPayload(wifi, nil, nil)
	frame := testFrame(nil, payload, []byte("TAIL"))

	tgt := target{Latitude: 22.544577, Longitude: 113.94114, Accuracy: 25}
	out, stats, wasGzip, err := patchRelocResponse(frame, tgt)
	if err != nil {
		t.Fatalf("patchRelocResponse: %v", err)
	}
	if wasGzip {
		t.Fatalf("wasGzip = true, want false")
	}
	if stats.Locations != 1 || stats.WiFi != 1 || stats.Cell != 0 || stats.Skipped != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if !bytes.Equal(out[:8], frame[:8]) || !bytes.HasSuffix(out, []byte("TAIL")) {
		t.Fatalf("frame header/tail not preserved")
	}
	// MAC address must be untouched.
	if !bytes.Contains(out, []byte("aa:bb:cc:dd:ee:ff")) {
		t.Fatalf("MAC address was not preserved")
	}
	wifiLocs, _ := decodeFrameLocations(t, out, 0)
	if len(wifiLocs) != 1 {
		t.Fatalf("got %d wifi locations, want 1", len(wifiLocs))
	}
	got := wifiLocs[0]
	if !approx(got[0], tgt.Latitude) || !approx(got[1], tgt.Longitude) || int(got[2]) != tgt.Accuracy {
		t.Fatalf("patched location = %v, want %v", got, tgt)
	}
}

func TestPatchRelocCellAndMultiLocations(t *testing.T) {
	wifiLoc1 := testLocation(1, 2, 10)
	wifiLoc2 := testLocation(3, 4, 20)
	wifi := testWiFiEntry("11:22:33:44:55:66", wifiLoc1, wifiLoc2)

	cellLocA := testLocation(5, 6, 30)
	cellA := testCellEntry(cellLocA)
	cellLocB := testLocation(7, 8, 40)
	cellB := testCellEntry(cellLocB)

	payload := testPayload(wifi, cellA, cellB)
	frame := testFrame(nil, payload, nil)
	tgt := target{Latitude: -33.8688, Longitude: -70.6693, Accuracy: 30}

	out, stats, _, err := patchRelocResponse(frame, tgt)
	if err != nil {
		t.Fatalf("patchRelocResponse: %v", err)
	}
	if stats.Locations != 4 || stats.WiFi != 1 || stats.Cell != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	wifiLocs, cellLocs := decodeFrameLocations(t, out, 0)
	if len(wifiLocs) != 2 || len(cellLocs) != 2 {
		t.Fatalf("wifi locs=%d cell locs=%d, want 2/2", len(wifiLocs), len(cellLocs))
	}
	for _, l := range append(wifiLocs, cellLocs...) {
		if !approx(l[0], tgt.Latitude) || !approx(l[1], tgt.Longitude) || int(l[2]) != tgt.Accuracy {
			t.Fatalf("patched location = %v, want %v", l, tgt)
		}
	}
}

func TestPatchRelocNonWifiEntryUntouched(t *testing.T) {
	// Field 2 contains a MAC that is not a MAC address: patchWiFi must leave it
	// alone and no stats should change.
	wifi := append([]byte{}, appendBytesField(nil, 1, 2, []byte("not-a-mac"))...)
	wifi = appendBytesField(wifi, 2, 2, testLocation(1, 2, 3))
	payload := testPayload(wifi, nil, nil)
	frame := testFrame(nil, payload, nil)
	out, stats, _, err := patchRelocResponse(frame, target{Latitude: 22.5, Longitude: 113.9, Accuracy: 25})
	if err == nil {
		t.Fatalf("expected error for non-matching payload, got out=%d stats=%+v", len(out), stats)
	}
}

func TestPatchRelocGzip(t *testing.T) {
	loc := testLocation(10, 20, 50)
	payload := testPayload(testWiFiEntry("aa:bb:cc:dd:ee:ff", loc), nil, nil)
	frame := testFrame(nil, payload, nil)
	compressed := gzipBytes(t, frame)

	tgt := target{Latitude: 37.7749, Longitude: -122.4194, Accuracy: 15}
	out, stats, wasGzip, err := patchRelocResponse(compressed, tgt)
	if err != nil {
		t.Fatalf("patchRelocResponse: %v", err)
	}
	if !wasGzip {
		t.Fatalf("wasGzip = false, want true")
	}
	if isGzip(out) {
		t.Fatalf("patched output is still gzip; wloc.js returns plain bytes and strips Content-Encoding")
	}
	if stats.Locations != 1 || stats.WiFi != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	wifiLocs, _ := decodeFrameLocations(t, out, 0)
	if len(wifiLocs) != 1 || !approx(wifiLocs[0][0], tgt.Latitude) || !approx(wifiLocs[0][1], tgt.Longitude) {
		t.Fatalf("unexpected patched location: %v", wifiLocs)
	}
}

func TestPatchRelocPrefixedFrameOffset(t *testing.T) {
	loc := testLocation(10, 20, 50)
	payload := testPayload(testWiFiEntry("aa:bb:cc:dd:ee:ff", loc), nil, nil)
	prefix := []byte{0x55, 0x66}
	frame := testFrame(prefix, payload, []byte{0x77})
	tgt := target{Latitude: 51.5074, Longitude: -0.1278, Accuracy: 25}

	out, stats, _, err := patchRelocResponse(frame, tgt)
	if err != nil {
		t.Fatalf("patchRelocResponse: %v", err)
	}
	if stats.Locations != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if !bytes.HasPrefix(out, prefix) || !bytes.HasSuffix(out, []byte{0x77}) {
		t.Fatalf("prefix/suffix not preserved")
	}
	wifiLocs, _ := decodeFrameLocations(t, out, 2)
	if len(wifiLocs) != 1 || !approx(wifiLocs[0][0], tgt.Latitude) || !approx(wifiLocs[0][1], tgt.Longitude) {
		t.Fatalf("unexpected patched location: %v", wifiLocs)
	}
}

func TestPatchRelocInvalidBodies(t *testing.T) {
	cases := [][]byte{
		nil,
		[]byte("short"),
		[]byte("this is definitely not a reloc frame at all, just some text"),
		testFrame(nil, []byte{0x08, 0x01, 0x10, 0x02}, nil), // valid protobuf but no locations
	}
	for i, body := range cases {
		out, stats, _, err := patchRelocResponse(body, target{Latitude: 22.5, Longitude: 113.9, Accuracy: 25})
		if err == nil {
			t.Fatalf("case %d: expected error, got out=%d stats=%+v", i, len(out), stats)
		}
	}
}

func TestJitterTarget(t *testing.T) {
	base := target{Latitude: 22.544577, Longitude: 113.94114, Accuracy: 25, RandomRadius: 50}
	if got, dist := jitterTarget(target{Latitude: 22.5, Longitude: 113.9, Accuracy: 25}); got.Latitude != 22.5 || got.Longitude != 113.9 || dist != 0 {
		t.Fatalf("zero radius must not jitter: %+v dist=%v", got, dist)
	}
	moved := false
	for i := 0; i < 200; i++ {
		got, dist := jitterTarget(base)
		if dist < 0 || dist > base.RandomRadius {
			t.Fatalf("dist %v outside radius %v", dist, base.RandomRadius)
		}
		if got.Accuracy != base.Accuracy {
			t.Fatalf("accuracy changed: %+v", got)
		}
		if got.Latitude < -90 || got.Latitude > 90 || got.Longitude < -180 || got.Longitude > 180 {
			t.Fatalf("jittered coordinates out of range: %+v", got)
		}
		if d := haversineMeters(base.Latitude, base.Longitude, got.Latitude, got.Longitude); d > base.RandomRadius+0.05 {
			t.Fatalf("jittered distance %.3fm exceeds radius %.3fm", d, base.RandomRadius)
		}
		if math.Abs(got.Latitude-base.Latitude) > 1e-9 || math.Abs(got.Longitude-base.Longitude) > 1e-9 {
			moved = true
		}
	}
	if !moved {
		t.Fatalf("jitter never moved the target")
	}
}

func haversineMeters(lat1, lon1, lat2, lon2 float64) float64 {
	const r = 6371000.0
	phi1, phi2 := lat1*math.Pi/180, lat2*math.Pi/180
	dPhi := (lat2 - lat1) * math.Pi / 180
	dLam := (lon2 - lon1) * math.Pi / 180
	a := math.Sin(dPhi/2)*math.Sin(dPhi/2) + math.Cos(phi1)*math.Cos(phi2)*math.Sin(dLam/2)*math.Sin(dLam/2)
	return 2 * r * math.Asin(math.Sqrt(a))
}

func TestMalformedLeaf(t *testing.T) {
	att, err := generateAttacker(false)
	if err != nil {
		t.Fatalf("generateAttacker: %v", err)
	}
	leaf := att.Certificate[0]
	if _, err := x509.ParseCertificate(leaf); err == nil {
		t.Fatalf("malformed leaf unexpectedly parses as a full X.509 certificate")
	}
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(leaf, &outer)
	if err != nil || len(rest) != 0 || outer.Tag != 16 || !outer.IsCompound {
		t.Fatalf("malformed leaf outer structure invalid: rest=%d err=%v outer=%+v", len(rest), err, outer)
	}
	var inner asn1.RawValue
	rest, err = asn1.Unmarshal(outer.Bytes, &inner)
	if err != nil || len(rest) != 0 || inner.Tag != 16 || !inner.IsCompound {
		t.Fatalf("malformed leaf must contain exactly one TBSCertificate element: rest=%d err=%v", len(rest), err)
	}

	ctl, err := generateAttacker(true)
	if err != nil {
		t.Fatalf("generateAttacker(control): %v", err)
	}
	if _, err := x509.ParseCertificate(ctl.Certificate[0]); err != nil {
		t.Fatalf("control leaf should parse: %v", err)
	}
}
