// Package prom implements a minimal Prometheus HTTP API client for the control plane API.
package prom

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxBodyBytes = 4 * 1024 * 1024

// Client queries a local Prometheus HTTP API.
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// NewClient constructs a Prometheus API Client pointing at baseURL.
func NewClient(baseURL string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &Client{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient: httpClient,
	}
}

// TargetStatus summarizes an active scrape target returned by /api/v1/targets.
type TargetStatus struct {
	Job        string `json:"job"`
	Endpoint   string `json:"endpoint"`
	Health     string `json:"health"`
	LastScrape string `json:"last_scrape,omitempty"`
	LastError  string `json:"last_error,omitempty"`
}

type targetsResp struct {
	Status string `json:"status"`
	Data   struct {
		ActiveTargets []struct {
			Labels     map[string]string `json:"labels"`
			ScrapeURL  string            `json:"scrapeUrl"`
			Health     string            `json:"health"`
			LastScrape string            `json:"lastScrape"`
			LastError  string            `json:"lastError"`
		} `json:"activeTargets"`
	} `json:"data"`
}

// Sample represents a single instant vector result from /api/v1/query.
type Sample struct {
	Labels map[string]string `json:"labels"`
	Value  float64           `json:"value"`
	Time   float64           `json:"time"`
}

// RangeSeries represents a single matrix time series from /api/v1/query_range.
type RangeSeries struct {
	Label  string            `json:"label"`
	Labels map[string]string `json:"labels,omitempty"`
	Points [][2]float64      `json:"points"`
}

type queryResp struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Value  []json.RawMessage `json:"value"`
		} `json:"result"`
	} `json:"data"`
}

type queryRangeResp struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string   `json:"metric"`
			Values [][]json.RawMessage `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

// Targets queries GET /api/v1/targets on Prometheus.
func (c *Client) Targets(ctx context.Context) ([]TargetStatus, error) {
	body, err := c.get(ctx, "/api/v1/targets", nil)
	if err != nil {
		return nil, err
	}
	var parsed targetsResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode prometheus targets: %w", err)
	}
	if parsed.Status != "success" {
		return nil, fmt.Errorf("prometheus targets returned status %q", parsed.Status)
	}
	out := make([]TargetStatus, 0, len(parsed.Data.ActiveTargets))
	for _, tgt := range parsed.Data.ActiveTargets {
		out = append(out, TargetStatus{
			Job:        tgt.Labels["job"],
			Endpoint:   tgt.ScrapeURL,
			Health:     tgt.Health,
			LastScrape: tgt.LastScrape,
			LastError:  tgt.LastError,
		})
	}
	return out, nil
}

// Query executes an instant PromQL query against GET /api/v1/query.
func (c *Client) Query(ctx context.Context, expr string) ([]Sample, error) {
	params := url.Values{}
	params.Set("query", expr)
	body, err := c.get(ctx, "/api/v1/query", params)
	if err != nil {
		return nil, err
	}
	var parsed queryResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode prometheus query: %w", err)
	}
	if parsed.Status != "success" {
		return nil, fmt.Errorf("prometheus query returned status %q", parsed.Status)
	}
	out := make([]Sample, 0, len(parsed.Data.Result))
	for _, r := range parsed.Data.Result {
		var ts, val float64
		if len(r.Value) >= 2 {
			_ = json.Unmarshal(r.Value[0], &ts)
			var valStr string
			if err := json.Unmarshal(r.Value[1], &valStr); err == nil {
				val, _ = strconv.ParseFloat(valStr, 64)
			}
		}
		out = append(out, Sample{
			Labels: r.Metric,
			Value:  val,
			Time:   ts,
		})
	}
	return out, nil
}

// QueryRange executes a PromQL range query against GET /api/v1/query_range.
func (c *Client) QueryRange(ctx context.Context, expr string, start, end time.Time, step time.Duration) ([]RangeSeries, error) {
	params := url.Values{}
	params.Set("query", expr)
	params.Set("start", strconv.FormatFloat(float64(start.UnixNano())/1e9, 'f', 3, 64))
	params.Set("end", strconv.FormatFloat(float64(end.UnixNano())/1e9, 'f', 3, 64))
	params.Set("step", fmt.Sprintf("%gs", step.Seconds()))

	body, err := c.get(ctx, "/api/v1/query_range", params)
	if err != nil {
		return nil, err
	}
	var parsed queryRangeResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode prometheus query_range: %w", err)
	}
	if parsed.Status != "success" {
		return nil, fmt.Errorf("prometheus query_range returned status %q", parsed.Status)
	}

	out := make([]RangeSeries, 0, len(parsed.Data.Result))
	for _, r := range parsed.Data.Result {
		pts := make([][2]float64, 0, len(r.Values))
		for _, pair := range r.Values {
			if len(pair) < 2 {
				continue
			}
			var ts float64
			if err := json.Unmarshal(pair[0], &ts); err != nil {
				continue
			}
			var valStr string
			if err := json.Unmarshal(pair[1], &valStr); err != nil {
				continue
			}
			val, err := strconv.ParseFloat(valStr, 64)
			if err != nil {
				continue
			}
			pts = append(pts, [2]float64{ts, val})
		}
		out = append(out, RangeSeries{
			Label:  formatSeriesLabel(r.Metric),
			Labels: r.Metric,
			Points: pts,
		})
	}
	return out, nil
}

func formatSeriesLabel(metric map[string]string) string {
	for _, key := range []string{"device", "groupname", "mountpoint", "instance", "job"} {
		if v := strings.TrimSpace(metric[key]); v != "" {
			return v
		}
	}
	return "total"
}

func (c *Client) get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("build prometheus request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("prometheus unreachable: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read prometheus response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("prometheus returned HTTP %d", resp.StatusCode)
	}
	return body, nil
}
