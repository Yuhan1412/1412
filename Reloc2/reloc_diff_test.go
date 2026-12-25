package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// findJSC returns the JavaScriptCore shell shipped with macOS, if present.
func findJSC() string {
	const frameworkJSC = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"
	if st, err := os.Stat(frameworkJSC); err == nil && !st.IsDir() {
		return frameworkJSC
	}
	if p, err := exec.LookPath("jsc"); err == nil {
		return p
	}
	return ""
}

// TestDifferentialAgainstWlocJS runs the original dist/wloc.js from the
// sibling wloc checkout under JavaScriptCore (Stash response mode) and
// compares its patched bytes with our Go port. It is skipped when the sibling
// repo or jsc is unavailable.
func TestDifferentialAgainstWlocJS(t *testing.T) {
	jsc := findJSC()
	if jsc == "" {
		t.Skip("jsc (JavaScriptCore shell) not available")
	}
	wlocJS, err := filepath.Abs(filepath.Join("..", "wloc", "dist", "wloc.js"))
	if err != nil {
		t.Skipf("resolve wloc.js: %v", err)
	}
	scriptBytes, err := os.ReadFile(wlocJS)
	if err != nil {
		t.Skipf("sibling wloc.js not available: %v", err)
	}

	dir := t.TempDir()
	// jsc's read() can stumble over non-ASCII paths, so copy everything into
	// an ASCII temp directory.
	if err := os.WriteFile(filepath.Join(dir, "wloc.js"), scriptBytes, 0o644); err != nil {
		t.Fatalf("copy wloc.js: %v", err)
	}

	// Build a payload that exercises Wi-Fi (including negative values and
	// extra fields), both cell record fields, and raw passthrough fields.
	wifi := testWiFiEntry("aa:bb:cc:dd:ee:ff",
		testLocation(10.5, 20.25, 100),
		testLocation(-33.8688, -70.6693, 55),
	)
	wifi = appendVarintField(wifi, 9, 123456789)
	wifi = appendBytesField(wifi, 7, 2, []byte("keep-me"))
	cellA := testCellEntry(testLocation(-12.345678, -98.765432, 30))
	cellA = appendVarintField(cellA, 1, 777)
	cellB := testCellEntry(testLocation(7, 8, 40), testLocation(0, 0, 5))

	var payload []byte
	payload = appendVarintField(payload, 1, 42)
	payload = appendBytesField(payload, 2, 2, wifi)
	payload = appendVarintField(payload, 19, 9)
	payload = appendBytesField(payload, 22, 2, cellA)
	payload = appendBytesField(payload, 24, 2, cellB)

	cases := []struct {
		name string
		in   []byte
	}{
		{"frame", testFrame(nil, payload, []byte("TAIL"))},
		{"prefixed frame", testFrame([]byte{0x55, 0x66}, payload, []byte{0x77, 0x88})},
		{"gzip frame", gzipBytes(t, testFrame(nil, payload, []byte("GZ")))},
		{"raw protobuf", payload},
		{"raw protobuf with prefix", append([]byte{0x99, 0x88, 0x77}, payload...)},
		{"garbage", []byte("this is definitely not a reloc frame, just text padding here")},
	}

	targets := []struct {
		name string
		tgt  target
	}{
		{"target_positive", target{Latitude: 22.544577, Longitude: 113.94114, Accuracy: 25}},
		// Negative coordinates exercise two's-complement varint encoding.
		{"target_negative", target{Latitude: -33.8688, Longitude: -70.6693, Accuracy: 12}},
	}

	resultRe := regexp.MustCompile(`RESULT:([0-9a-f]*)`)
	for _, tt := range targets {
		t.Run(tt.name, func(t *testing.T) {
			inPath := filepath.Join(dir, "in-"+tt.name+".hex")
			// The target in the harness must match the target passed to Go.
			harness := fmt.Sprintf(`globalThis.$script = { startTime: Date.now() };
globalThis.$environment = { "stash-version": "3.2.5" };
globalThis.$persistentStore = {
  read: function () { return JSON.stringify({ longitude: %v, latitude: %v, accuracy: %d, randomRadius: 0 }); },
  write: function () { return true; }
};
globalThis.$request = { url: "https://gs-loc-cn.apple.com/clls/wloc", method: "POST", headers: {} };
function hexToBytes(h) { var a = []; for (var i = 0; i + 1 < h.length; i += 2) a.push(parseInt(h.slice(i, i + 2), 16)); return new Uint8Array(a); }
function bytesToHex(b) { var s = ""; for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16); return s; }
globalThis.$response = { status: 200, headers: { "Content-Type": "application/octet-stream" }, body: hexToBytes(read("__IN__").trim()) };
globalThis.$done = function (p) { print("RESULT:" + (p && p.body ? bytesToHex(p.body) : "UNCHANGED")); };
globalThis.console = { log: function () {}, error: function () {}, warn: function () {}, debug: function () {} };
(0, eval)(read("__JS__"));
drainMicrotasks();
`, tt.tgt.Longitude, tt.tgt.Latitude, tt.tgt.Accuracy)
			harness = strings.ReplaceAll(harness, "__IN__", inPath)
			harness = strings.ReplaceAll(harness, "__JS__", filepath.Join(dir, "wloc.js"))
			harnessPath := filepath.Join(dir, "harness-"+tt.name+".js")
			if err := os.WriteFile(harnessPath, []byte(harness), 0o644); err != nil {
				t.Fatalf("write harness: %v", err)
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					if err := os.WriteFile(inPath, []byte(hex.EncodeToString(tc.in)), 0o644); err != nil {
						t.Fatalf("write input: %v", err)
					}
					cmd := exec.Command(jsc, harnessPath)
					out, err := cmd.CombinedOutput()
					if err != nil {
						t.Fatalf("jsc failed: %v\n%s", err, out)
					}
					m := resultRe.FindSubmatch(out)
					if m == nil {
						t.Fatalf("no RESULT in jsc output:\n%s", out)
					}
					jsPatched, err := hex.DecodeString(string(m[1]))
					if err != nil {
						t.Fatalf("decode jsc hex: %v", err)
					}

					goPatched, _, _, goErr := patchRelocResponse(tc.in, tt.tgt)
					if goErr != nil {
						// When wloc.js cannot patch, it returns the original body.
						if tc.name != "garbage" {
							t.Fatalf("Go patch failed on %s case: %v", tc.name, goErr)
						}
						if !bytes.Equal(jsPatched, tc.in) {
							t.Fatalf("wloc.js changed a garbage body:\n got %x\nwant %x", jsPatched, tc.in)
						}
						return
					}
					if tc.name == "garbage" {
						t.Fatalf("Go patched a garbage body")
					}
					if !bytes.Equal(goPatched, jsPatched) {
						t.Fatalf("Go and wloc.js outputs differ\n go (%d bytes): %x\n js (%d bytes): %x",
							len(goPatched), goPatched, len(jsPatched), jsPatched)
					}
				})
			}
		})
	}
}
