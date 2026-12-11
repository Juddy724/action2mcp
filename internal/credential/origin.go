package credential

import (
	"net"
	"net/url"
	"strings"
)

// ApplyDefaultScheme prepends http:// for local/private/explicitly-non-443-ported
// bare hosts, and https:// for ordinary public hostnames, when no scheme is given.
func ApplyDefaultScheme(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "://") {
		return raw
	}
	authority := raw
	if idx := strings.IndexAny(authority, "/?#"); idx >= 0 {
		authority = authority[:idx]
	}
	scheme := "https://"
	if u, err := url.Parse("http://" + authority); err == nil && u.Hostname() != "" {
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		port := u.Port()
		isLocalHost := host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local")
		ip := net.ParseIP(host)
		isPrivateIP := ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
		if isLocalHost || isPrivateIP || (port != "" && port != "443") {
			scheme = "http://"
		}
	}
	return scheme + raw
}

func Origin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = ApplyDefaultScheme(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "wss":
		scheme = "https"
	case "ws":
		scheme = "http"
	case "http", "https":
	default:
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" || u.Scheme == "ws" {
			// already mapped scheme
		}
	} else if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		// Keep non-default ports. If Hostname() stripped brackets, JoinHostPort handles IPv6.
		if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") {
			return scheme + "://" + net.JoinHostPort(host, port)
		}
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func HeaderKey(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}
