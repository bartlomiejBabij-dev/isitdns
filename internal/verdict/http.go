package verdict

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
)

// judgeHTTP reports whether the web server is broken, and how.
func judgeHTTP(f *probe.Facts, now time.Time) (Verdict, bool) {
	h, t := f.HTTP, f.Target
	port := t.Port
	broken := func(code, culprit, why, who string, fix ...string) (Verdict, bool) {
		return notDNS(code, culprit, why, who, fix...), true
	}

	switch {
	case h.Loop:
		fix := "check the redirect rules on the server"
		if hopsChangeScheme(h.Hops) {
			fix = "behind Cloudflare: set the SSL/TLS mode to Full (strict), not Flexible"
		}
		return broken("redirect-loop", "The site redirects in circles.",
			fmt.Sprintf("After %d redirects it still points to %s.", len(h.Hops)-1, withoutQuery(h.Hops[len(h.Hops)-1])), Server,
			fix, "or clear the site's cookies")

	case h.WantsTLS:
		secure := t
		secure.TLS, secure.Scheme = true, "https"
		return broken("needs-https", "That port wants HTTPS.",
			fmt.Sprintf("Port %d of %s speaks TLS, and you asked it in plain HTTP.", port, t.Display), You,
			"use "+strings.TrimSuffix(secure.URL(), "/"))

	case h.WantsCert:
		return broken("client-cert", "The server wants a client certificate.",
			"It only talks to programs that can identify themselves with a certificate of their own (mutual TLS).", You,
			"curl --cert client.pem --key client.key "+withoutQuery(t.URL()))

	case h.Kind == neterr.TimedOut:
		return broken("no-response", "The server accepts connections but never answers.",
			fmt.Sprintf("It took the request and stayed silent for %s. The application behind it hangs or is overloaded.", span(h.Took)), Server,
			"look at the application's logs and load")

	case h.Kind == neterr.Closed || h.Kind == neterr.Reset:
		if here(f) {
			return hangsUp(f), true
		}
		return broken("empty-reply", "The server hangs up without an answer.",
			"It accepted the request and closed the connection. The application probably crashed.", Server,
			"look at the application's logs")

	case h.Kind != neterr.None:
		return broken("bad-response", "The server doesn't speak proper HTTP.",
			"What came back is not an HTTP response: "+lastPart(h.Err)+".", Server,
			fmt.Sprintf("check that a web server is behind port %d", port))

	case strings.HasPrefix(h.Server, "AirTunes") && here(f):
		return broken("port-taken", fmt.Sprintf("macOS sits on port %d.", port),
			"The answer comes from the AirPlay Receiver, not from your app.", You,
			"let your app use another port", "or turn AirPlay off: System Settings > General > AirDrop & Handoff")

	case h.Status/100 == 5:
		return serverError(f, now), true
	}
	return Verdict{}, false
}

// cloudflareErrors explains the status codes Cloudflare invented.
var cloudflareErrors = map[int]string{
	520: "the server behind it sent something incomprehensible",
	521: "the server behind it refuses connections",
	522: "the server behind it does not answer",
	523: "the server behind it cannot be reached",
	524: "the server behind it took too long",
	525: "the TLS handshake with the server behind it fails",
	526: "the server behind it has an invalid certificate",
	530: "it cannot find the server behind it",
}

func serverError(f *probe.Facts, now time.Time) Verdict {
	h := f.HTTP
	status := statusText(h.Status)
	switch h.Status {
	case 502, 504:
		return notDNS("bad-gateway", "The application behind the web server is down.",
			fmt.Sprintf("The server answers %s: the front door works, what is behind it does not.", status), Server,
			"check that the application runs, and where the proxy looks for it")
	case 503:
		why := fmt.Sprintf("The server answers %s: it is overloaded or under maintenance.", status)
		if pause := retryAfter(h.RetryAfter, now); pause > 0 {
			why += " It asks you to come back in " + span(pause) + "."
		}
		return notDNS("unavailable", "The server is not ready.", why, Server, "wait a little: isitdns --wait 5m "+f.Target.String())
	}
	if reason := cloudflareErrors[h.Status]; reason != "" {
		return notDNS("cloudflare-error", "The server behind Cloudflare is the problem.",
			fmt.Sprintf("Cloudflare answers with error %d: %s.", h.Status, reason), Server,
			"check the origin server and its firewall")
	}
	return notDNS("server-error", "The application is broken.",
		fmt.Sprintf("The server answers %s.", status), Server, "look at the application's logs")
}

// answer returns a verdict for connections that work but whose response is not
// a plain success. Nil means success.
func answer(f *probe.Facts, now time.Time) *Verdict {
	h := f.HTTP
	if h == nil || f.Self || h.Status < 400 || h.Status >= 500 {
		return nil
	}
	why, fix := "it does not like this request", "check the request"
	switch h.Status {
	case 401:
		why, fix = "it wants you to log in", "send credentials"
	case 403:
		why, fix = "it knows what you want and says no", "check permissions, or whether your address is blocked"
		if h.Challenge {
			why, fix = "Cloudflare wants proof that you are human", "use a browser; scripts do not get through"
		}
	case 404:
		why, fix = "there is nothing at this address", "check the path"
	case 429:
		why, fix = "you sent too many requests", "slow down"
		if pause := retryAfter(h.RetryAfter, now); pause > 0 {
			fix = "slow down, and try again in " + span(pause)
		}
	case 451:
		why, fix = "the page is blocked for legal reasons", "none from here"
	}
	v := notDNS(fmt.Sprintf("http-%d", h.Status), fmt.Sprintf("The connection works, the server says %d.", h.Status),
		fmt.Sprintf("%s: %s.", statusText(h.Status), why), "", fix)
	return &v
}

// retryAfter reads the header of that name: seconds or a date.
func retryAfter(header string, now time.Time) time.Duration {
	if seconds, err := strconv.Atoi(header); err == nil && seconds < 1e8 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(header); err == nil {
		return at.Sub(now)
	}
	return 0
}

func statusText(status int) string {
	if text := http.StatusText(status); text != "" {
		return fmt.Sprintf("%d %s", status, text)
	}
	return fmt.Sprint(status)
}

func hopsChangeScheme(hops []string) bool {
	secure, plain := false, false
	for _, hop := range hops {
		secure = secure || strings.HasPrefix(hop, "https:")
		plain = plain || strings.HasPrefix(hop, "http:")
	}
	return secure && plain
}

func withoutQuery(url string) string {
	url, _, _ = strings.Cut(url, "?")
	return url
}

// lastPart shortens a wrapped Go error to its innermost message.
func lastPart(err string) string {
	if i := strings.LastIndex(err, `": `); i >= 0 {
		err = err[i+3:]
	}
	err = strings.TrimPrefix(err, "net/http: HTTP/1.x transport connection broken: ")
	if len(err) > 120 {
		err = err[:120] + "…"
	}
	return err
}
