package main

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// parse.go implements GET /reloc-settings/parse?u=<urlencoded map link>:
// parse an Apple Maps / Amap share link server-side, convert GCJ-02
// coordinates to WGS-84, save them as the current target (acc=65,
// radius=50) and return JSON. Used by the "设置位置" share-sheet shortcut
// so coordinates never pass through a third-party worker.

var parseHTTPClient = &http.Client{
	Timeout: 12 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("重定向次数过多")
		}
		if !allowedMapHost(req.URL.Hostname()) {
			return errors.New("不允许跳转到该域名: " + req.URL.Hostname())
		}
		return nil
	},
}

// allowedMapHost limits link fetching to Apple Maps / Amap hosts so the
// endpoint cannot be used as an SSRF proxy into the LAN.
func allowedMapHost(host string) bool {
	host = strings.ToLower(host)
	for _, suffix := range []string{
		"maps.apple.com",
		"maps.apple.com.cn",
		"amap.com",
		"autonavi.com",
	} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func isAmapHost(host string) bool {
	host = strings.ToLower(host)
	return host == "amap.com" || strings.HasSuffix(host, ".amap.com") ||
		host == "autonavi.com" || strings.HasSuffix(host, ".autonavi.com")
}

func inChinaBBox(lat, lon float64) bool {
	return lon >= 72.004 && lon <= 137.8347 && lat >= 0.8293 && lat <= 55.8271
}

// gcj02ToWGS84 converts GCJ-02 coordinates to WGS-84 (iterative inverse
// of the standard GCJ-02 offset).
func gcj02ToWGS84(lat, lon float64) (float64, float64) {
	if !inChinaBBox(lat, lon) {
		return lat, lon
	}
	wLat, wLon := lat, lon
	for i := 0; i < 5; i++ {
		dLat, dLon := gcjOffset(wLat, wLon)
		wLat = lat - dLat
		wLon = lon - dLon
	}
	return wLat, wLon
}

func gcjOffset(lat, lon float64) (float64, float64) {
	const a = 6378245.0
	const ee = 0.00669342162296594323
	dLat := transformLat(lon-105.0, lat-35.0)
	dLon := transformLon(lon-105.0, lat-35.0)
	radLat := lat / 180.0 * math.Pi
	magic := math.Sin(radLat)
	magic = 1 - ee*magic*magic
	sqrtMagic := math.Sqrt(magic)
	dLat = (dLat * 180.0) / ((a * (1 - ee)) / (magic * sqrtMagic) * math.Pi)
	dLon = (dLon * 180.0) / (a / sqrtMagic * math.Cos(radLat) * math.Pi)
	return dLat, dLon
}

func transformLat(x, y float64) float64 {
	ret := -100.0 + 2.0*x + 3.0*y + 0.2*y*y + 0.1*x*y + 0.2*math.Sqrt(math.Abs(x))
	ret += (20.0*math.Sin(6.0*x*math.Pi) + 20.0*math.Sin(2.0*x*math.Pi)) * 2.0 / 3.0
	ret += (20.0*math.Sin(y*math.Pi) + 40.0*math.Sin(y/3.0*math.Pi)) * 2.0 / 3.0
	ret += (160.0*math.Sin(y/12.0*math.Pi) + 320*math.Sin(y*math.Pi/30.0)) * 2.0 / 3.0
	return ret
}

func transformLon(x, y float64) float64 {
	ret := 300.0 + x + 2.0*y + 0.1*x*x + 0.1*x*y + 0.1*math.Sqrt(math.Abs(x))
	ret += (20.0*math.Sin(6.0*x*math.Pi) + 20.0*math.Sin(2.0*x*math.Pi)) * 2.0 / 3.0
	ret += (20.0*math.Sin(x*math.Pi) + 40.0*math.Sin(x/3.0*math.Pi)) * 2.0 / 3.0
	ret += (150.0*math.Sin(x/12.0*math.Pi) + 300.0*math.Sin(x/30.0*math.Pi)) * 2.0 / 3.0
	return ret
}

var coordPairRe = regexp.MustCompile(`(-?\d{1,3}\.\d+)\s*,\s*(-?\d{1,3}\.\d+)`)

func validLatLon(lat, lon float64) bool {
	return !math.IsNaN(lat) && !math.IsNaN(lon) &&
		lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 &&
		!(lat == 0 && lon == 0)
}

func parsePair(v string, lonFirst bool) (lat, lon float64, ok bool) {
	m := coordPairRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return 0, 0, false
	}
	a, err1 := strconv.ParseFloat(m[1], 64)
	b, err2 := strconv.ParseFloat(m[2], 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	if lonFirst {
		lat, lon = b, a
	} else {
		lat, lon = a, b
	}
	if !validLatLon(lat, lon) {
		// Try swapped order before giving up.
		if validLatLon(lon, lat) {
			return lon, lat, true
		}
		return 0, 0, false
	}
	return lat, lon, true
}

// extractCoords pulls lat/lon + place name out of a map URL.
// Apple Maps params are lat,lng; Amap params are lng,lat.
func extractCoords(u *url.URL) (lat, lon float64, name string, ok bool) {
	q := u.Query()
	amap := isAmapHost(u.Hostname())

	for _, key := range []string{"name", "title", "pname", "dname", "q"} {
		if v := strings.TrimSpace(q.Get(key)); v != "" {
			if _, _, isCoord := parsePair(v, amap); !isCoord {
				name = v
				break
			}
		}
	}

	// Separate lat/lon params.
	latStr := firstQuery(q, "lat", "latitude")
	lonStr := firstQuery(q, "lon", "lng", "longitude")
	if latStr != "" && lonStr != "" {
		la, e1 := strconv.ParseFloat(latStr, 64)
		lo, e2 := strconv.ParseFloat(lonStr, 64)
		if e1 == nil && e2 == nil && validLatLon(la, lo) {
			return la, lo, name, true
		}
	}

	latFirstKeys := []string{"ll", "coordinate", "sll", "daddr", "q"}
	lonFirstKeys := []string{"position", "center", "lnglat", "location", "destination", "to", "from"}
	if amap {
		latFirstKeys, lonFirstKeys = lonFirstKeys, latFirstKeys
		// Amap "q" is a keyword, not coordinates; drop it from pair search.
		lonFirstKeys = removeKey(lonFirstKeys, "q")
	}
	for _, key := range latFirstKeys {
		if v := q.Get(key); v != "" {
			if la, lo, found := parsePair(v, false); found {
				return la, lo, name, true
			}
		}
	}
	for _, key := range lonFirstKeys {
		if v := q.Get(key); v != "" {
			if la, lo, found := parsePair(v, true); found {
				return la, lo, name, true
			}
		}
	}

	// Regex fallback over the whole URL text.
	decoded, err := url.QueryUnescape(u.String())
	if err != nil {
		decoded = u.String()
	}
	if la, lo, found := parsePair(decoded, amap); found {
		return la, lo, name, true
	}
	return 0, 0, name, false
}

func firstQuery(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			return v
		}
	}
	return ""
}

func removeKey(keys []string, drop string) []string {
	out := keys[:0]
	for _, k := range keys {
		if k != drop {
			out = append(out, k)
		}
	}
	return out
}

// resolveMapLink returns WGS-84 lat/lon and place name for a share link.
func resolveMapLink(raw string) (lat, lon float64, name string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return 0, 0, "", errors.New("链接无效")
	}
	if !allowedMapHost(u.Hostname()) {
		return 0, 0, "", errors.New("只支持苹果地图/高德链接: " + u.Hostname())
	}

	la, lo, nm, ok := extractCoords(u)
	if !ok {
		// Short link: follow redirects (max 5) and parse the final URL.
		req, rerr := http.NewRequest(http.MethodGet, u.String(), nil)
		if rerr != nil {
			return 0, 0, "", rerr
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15")
		resp, rerr := parseHTTPClient.Do(req)
		if rerr != nil {
			return 0, 0, "", errors.New("打开链接失败: " + rerr.Error())
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		final := resp.Request.URL
		la, lo, nm, ok = extractCoords(final)
		if !ok {
			return 0, 0, "", errors.New("链接里没找到坐标")
		}
		u = final
	}

	// Amap is always GCJ-02; Apple Maps inside China is GCJ-02 too.
	if isAmapHost(u.Hostname()) || inChinaBBox(la, lo) {
		la, lo = gcj02ToWGS84(la, lo)
	}
	if !validLatLon(la, lo) {
		return 0, 0, "", errors.New("坐标超出范围")
	}
	return la, lo, nm, nil
}

func (s *server) handleParseHTTP(w http.ResponseWriter, r *http.Request) {
	addSettingsHeaders(w.Header())
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	respond := func(m map[string]any) {
		body, _ := json.Marshal(m)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	}
	raw := r.URL.Query().Get("u")
	if strings.TrimSpace(raw) == "" {
		respond(map[string]any{"success": false, "error": "缺少 u 参数（地图分享链接）"})
		return
	}
	lat, lon, name, err := resolveMapLink(raw)
	if err != nil {
		respond(map[string]any{"success": false, "error": err.Error()})
		return
	}
	radius := 50.0
	if err := s.store.Save(lon, lat, 65, &radius); err != nil {
		respond(map[string]any{"success": false, "error": err.Error()})
		return
	}
	s.store.logf("[RELOC] 已解析地图链接并保存坐标: lon=%.6f lat=%.6f name=%q", lon, lat, name)
	respond(map[string]any{
		"success":      true,
		"latitude":     lat,
		"longitude":    lon,
		"name":         name,
		"accuracy":     65,
		"randomRadius": radius,
	})
}
