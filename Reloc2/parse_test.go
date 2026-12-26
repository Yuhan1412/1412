package main

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestGCJ02ToWGS84(t *testing.T) {
	// Beijing GCJ-02 (lng 116.404, lat 39.915) -> WGS-84 approx
	// lng 116.3978, lat 39.9136.
	lat, lon := gcj02ToWGS84(39.915, 116.404)
	if math.Abs(lat-39.9136) > 0.001 || math.Abs(lon-116.3978) > 0.001 {
		t.Fatalf("gcj02ToWGS84 = %f,%f", lat, lon)
	}
	// Outside China: unchanged.
	lat, lon = gcj02ToWGS84(37.7749, -122.4194)
	if lat != 37.7749 || lon != -122.4194 {
		t.Fatalf("outside China changed: %f,%f", lat, lon)
	}
}

func TestResolveAppleLink(t *testing.T) {
	lat, lon, name, err := resolveMapLink("https://maps.apple.com/?ll=34.480341,114.460984&q=%E9%80%9A%E8%AE%B8")
	if err != nil {
		t.Fatal(err)
	}
	if name != "通许" {
		t.Fatalf("name = %q", name)
	}
	// GCJ-02 in China must shift by a few hundred metres, not stay put.
	if math.Abs(lat-34.480341) < 0.0005 && math.Abs(lon-114.460984) < 0.0005 {
		t.Fatalf("coords not converted: %f,%f", lat, lon)
	}
	if math.Abs(lat-34.480341) > 0.01 || math.Abs(lon-114.460984) > 0.01 {
		t.Fatalf("coords shifted too far: %f,%f", lat, lon)
	}
}

func TestResolveAmapLink(t *testing.T) {
	// Amap position is lng,lat.
	lat, lon, _, err := resolveMapLink("https://uri.amap.com/marker?position=114.460984,34.480341&name=test")
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(lat-34.48) > 0.01 || math.Abs(lon-114.46) > 0.01 {
		t.Fatalf("amap coords = %f,%f", lat, lon)
	}
}

func TestResolveRejectsOtherHosts(t *testing.T) {
	if _, _, _, err := resolveMapLink("http://192.168.5.1/admin"); err == nil {
		t.Fatal("expected host rejection")
	}
}

func TestParseEndpointSaves(t *testing.T) {
	store := newStateStore("", nil)
	srv := &server{store: store}
	ts := httptest.NewServer(srv.uiHandler())
	defer ts.Close()

	link := "https://maps.apple.com/?ll=31.2304,121.4737&q=Shanghai"
	resp, err := http.Get(ts.URL + "/reloc-settings/parse?u=" + url.QueryEscape(link))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["success"] != true || body["name"] != "Shanghai" {
		t.Fatalf("body = %v", body)
	}
	tgt, ok := store.Target()
	if !ok || tgt.Accuracy != 65 || tgt.RandomRadius != 50 {
		t.Fatalf("store = %+v ok=%v", tgt, ok)
	}

	// Clear endpoint (recovery shortcut) still works.
	resp2, err := http.Get(ts.URL + "/reloc-settings/save?action=clear")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var body2 map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&body2); err != nil {
		t.Fatal(err)
	}
	if body2["success"] != true {
		t.Fatalf("clear body = %v", body2)
	}
	if _, ok := store.Target(); ok {
		t.Fatal("target not cleared")
	}
}
