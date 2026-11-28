package proxy

import (
	"net/http"
	"strconv"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

func rateLimitResponse(h http.Header, params map[string]any, status int, seq uint64, now time.Time) string {
	ms := fault.Int(params, "retry_after_ms", 0)
	provider := fault.String(params, "provider", "none")
	if provider != "stripe" {
		seconds := 5
		if _, ok := params["retry_after_ms"]; ok {
			seconds = max(1, (ms+999)/1000)
		}
		h.Set("Retry-After", strconv.Itoa(fault.Int(params, "retry_after_sec", seconds)))
		h.Set("X-Glitchdeck-Fault", "rate-limit")
	}
	if _, ok := params["retry_after_ms"]; ok && provider != "gemini" && provider != "stripe" {
		// Retry-After-Ms is not yet verified against the live Anthropic API.
		h.Set("Retry-After-Ms", strconv.Itoa(ms))
	}
	body := fault.String(params, "body", "")
	reset := fault.Int(params, "reset_sec", 0)
	switch provider {
	case "openai":
		h.Set("X-Ratelimit-Limit-Requests", strconv.Itoa(fault.Int(params, "burst", 1)))
		h.Set("X-Ratelimit-Remaining-Requests", "0")
		if reset > 0 {
			duration := strconv.Itoa(reset) + "s"
			h.Set("X-Ratelimit-Reset-Requests", duration)
			h.Set("X-Ratelimit-Reset-Tokens", duration)
		}
		h.Set("X-Request-Id", "req_glitchdeck_"+strconv.FormatUint(seq, 10))
	case "anthropic":
		h.Set("Anthropic-Ratelimit-Requests-Remaining", "0")
		if reset > 0 {
			h.Set("Anthropic-Ratelimit-Requests-Reset", now.UTC().Add(time.Duration(reset)*time.Second).Format(time.RFC3339))
		}
		h.Set("Request-Id", "req_glitchdeck_"+strconv.FormatUint(seq, 10))
	case "stripe":
		// https://docs.stripe.com/api/errors, https://docs.stripe.com/error-codes, https://docs.stripe.com/rate-limits
		h.Set("Stripe-Rate-Limited-Reason", "global-rate")
	}
	if body != "" {
		return body
	}
	switch provider {
	case "openai":
		body = `{"error":{"message":"Rate limit reached (glitchdeck)","type":"requests","param":null,"code":"rate_limit_exceeded"}}`
	case "anthropic":
		if status == 529 {
			body = `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`
		} else {
			body = `{"type":"error","error":{"type":"rate_limit_error","message":"Rate limit reached (glitchdeck)"}}`
		}
	case "gemini":
		code := "RESOURCE_EXHAUSTED"
		if status == 503 {
			code = "UNAVAILABLE"
		}
		body = `{"error":{"code":` + strconv.Itoa(status) + `,"message":"Resource has been exhausted (e.g. check quota).","status":"` + code + `"}}`
	case "stripe":
		body = `{"error":{"code":"rate_limit","doc_url":"https://docs.stripe.com/error-codes/rate-limit","message":"Too many requests hit the API too quickly. We recommend an exponential backoff of your requests.","type":"invalid_request_error"}}`
	default:
		return body
	}
	h.Set("Content-Type", "application/json")
	return body
}
