package verdict

import (
	"fmt"
	"slices"
	"time"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
	"github.com/bartlomiejBabij-dev/isitdns/internal/neterr"
	"github.com/bartlomiejBabij-dev/isitdns/internal/probe"
)

// judgeSelf answers the question behind a bare "isitdns": is it me?
func judgeSelf(f *probe.Facts, now time.Time) Verdict {
	status, h := f.DNS.System.Status, f.HTTP
	switch {
	case f.Proxy == nil && (status.Silent() || status == dns.ServFail):
		return judgeDNS(f)
	case f.Proxy == nil && deniesCheck(f):
		// DNS answers. It just does not like the server this check uses.
		if f.Net != nil && !f.Net.Online {
			return noInternet(f)
		}
		v := works(f, now)
		v.Notes = append(v.Notes, fmt.Sprintf("Your DNS server blocks %s, so this could not check for a login page.", f.Target.Host))
		return v
	case h != nil && h.Kind == neterr.None && (h.Status < 400 && h.Status != 204 || h.Status == 511):
		return loginPage()
	case f.Proxy != nil && h != nil && h.Status/100 == 5:
		return proxyVerdict(f, h.Status)
	case f.Proxy != nil && h != nil && h.Status/100 == 4:
		v := works(f, now)
		v.Notes = append(v.Notes, fmt.Sprintf("The proxy answers %s for %s, so this only checked the way to the proxy.", statusText(h.Status), f.Target.Host))
		return v
	case h != nil && h.Status == 204:
		return works(f, now)
	case f.Net != nil && f.Net.Online:
		v := works(f, now)
		v.Notes = append(v.Notes, f.Target.Host+" does not answer, so this could not check for a login page.")
		return v
	}
	return noInternet(f)
}

// deniesCheck reports whether DNS works but filters the server that a check of
// the connection itself relies on.
func deniesCheck(f *probe.Facts) bool {
	status := f.DNS.System.Status
	return f.Self && (status == dns.NXDomain || status == dns.NoAddress || f.Blocked())
}

func loginPage() Verdict {
	return notDNS("login-page", "A login page is in the way.",
		"This network wants you to sign in first, like in a hotel, a train or a café.", Network,
		"open http://neverssl.com in a browser and sign in")
}

func noInternet(f *probe.Facts) Verdict {
	where := "This machine is connected to a network"
	if f.Net != nil && f.Net.LocalIP.IsValid() {
		where += " (" + f.Net.LocalIP.String() + ")"
	}
	return notDNS("no-internet", "Your internet connection is down.",
		where+", but nothing beyond it answers.", Network,
		"restart the router", "or try another network, such as a phone hotspot", "if a VPN is on, reconnect it")
}

// sshOverHTTPS lists git servers that take SSH on port 443 as well, for people
// behind firewalls that block port 22.
var sshOverHTTPS = map[string]string{
	"github.com":    "ssh.github.com",
	"gitlab.com":    "altssh.gitlab.com",
	"bitbucket.org": "altssh.bitbucket.org",
}

func judgeTCP(f *probe.Facts) Verdict {
	t, d := f.Target, f.DNS
	port, host := t.Port, t.Display
	addrs := dialList(f.TCP)
	all := func(kinds ...neterr.Kind) bool {
		return !slices.ContainsFunc(f.TCP, func(d probe.Dial) bool { return !slices.Contains(kinds, d.Kind) })
	}
	some := func(kind neterr.Kind) bool {
		return slices.ContainsFunc(f.TCP, func(d probe.Dial) bool { return d.Kind == kind })
	}

	if f.Elsewhere != nil {
		return wrongAddress(f, "does not answer")
	}
	if here(f) {
		start := startService(port)
		if port == 80 { // most likely nobody mentioned a port
			start = fmt.Sprintf("name the port your app uses, for example: isitdns %s:3000", host)
		}
		return notDNS("port-closed", fmt.Sprintf("Nothing on this machine listens on port %d.", port),
			fmt.Sprintf("%s refuses the connection, so %s is not running, or it uses another port.", host, serviceName(port)),
			You, start, "in a container, localhost is the container itself: use the service name")
	}
	if other := sshOverHTTPS[t.Host]; other != "" && port == 22 && (len(f.OtherPort) > 0 || all(neterr.Refused)) {
		return notDNS("ssh-blocked", "Your network blocks SSH.",
			fmt.Sprintf("%s accepts SSH from anywhere, but nothing gets through to its port 22 from here. Companies and hotels often block it. It takes SSH on port 443 as well, at %s.", t.Host, other),
			Network, fmt.Sprintf("in ~/.ssh/config: Host %s, Hostname %s, Port 443", t.Host, other),
			"or use the https:// address of the repository")
	}
	if all(neterr.Refused) {
		return notDNS("port-closed", fmt.Sprintf("Nothing listens on port %d.", port),
			fmt.Sprintf("%s is up but refuses connections on that port: %s is stopped, uses another port, or only accepts connections from its own machine.", named(f), serviceName(port)),
			Server, fmt.Sprintf("on the server: check that %s runs and listens on 0.0.0.0:%d", serviceName(port), port))
	}
	if all(neterr.Denied) {
		return notDNS("blocked-locally", "This machine does not allow the connection.",
			fmt.Sprintf("The operating system refused to connect to %s.", addrs), You,
			"check the local firewall or sandbox")
	}

	ipv6Only := !slices.ContainsFunc(f.TCP, func(d probe.Dial) bool { return d.Addr.Addr().Is4() })
	if ipv6Only && !d.Literal && f.Net != nil && f.Net.LocalIP.Is4() {
		return notDNS("ipv6-only", "It's IPv6.",
			fmt.Sprintf("%s has only an IPv6 address, and your network speaks IPv4 only.", host), Network,
			"use a network with IPv6", "or ask the site to add an IPv4 address (A record)")
	}
	if isPrivate(f.TCP[0].Addr.Addr()) {
		return notDNS("private-address", "You're outside the network it lives in.",
			fmt.Sprintf("%s is a private address, and nothing answers there from here.", addrs), Network,
			"connect or reconnect the VPN",
			fmt.Sprintf("already inside? check that the machine is on and port %d is open", port))
	}
	if f.Net != nil && f.Net.Checked && !f.Net.Online {
		return noInternet(f)
	}
	if all(neterr.NoRoute) {
		return notDNS("no-route", "There is no route to the server.",
			fmt.Sprintf("%s cannot be reached from this network at all.", addrs), Network,
			"check the VPN and routing", "or try another network")
	}
	if port == 25 {
		return notDNS("smtp-blocked", "Your provider blocks port 25.",
			"Home connections and clouds such as AWS, Google Cloud and Azure block outgoing port 25 to stop spam.", Network,
			"send through port 587 or 465 instead")
	}
	if len(f.OtherPort) > 0 {
		return notDNS("port-filtered", fmt.Sprintf("A firewall blocks port %d.", port),
			fmt.Sprintf("%s answers on port %d but stays silent on %d. A stopped service would refuse; silence means filtering.",
				named(f), f.OtherPort[0].Addr.Port(), port),
			Server, fmt.Sprintf("open port %d for your address in the firewall or security group", port),
			"or try another network, in case yours filters it")
	}
	why := fmt.Sprintf("%s does not react on port %d: the machine is off, or a firewall drops the traffic.", named(f), port)
	if some(neterr.Refused) {
		why = fmt.Sprintf("None of the addresses of %s accepts connections on port %d (%s).", host, port, addrs)
	}
	return notDNS("no-answer", "The server doesn't answer.", why, Server,
		"check that the server runs, and that its firewall lets you in",
		"or try another network, in case yours filters it")
}

// here reports whether the target turned out to be this very machine.
func here(f *probe.Facts) bool {
	return f.Target.IsLoopback() || len(f.TCP) > 0 &&
		!slices.ContainsFunc(f.TCP, func(d probe.Dial) bool {
			return !d.Addr.Addr().IsLoopback() && !d.Addr.Addr().IsUnspecified()
		})
}

// wrongAddress blames the source of an address that leads to the wrong place
// while another source has a working one.
func wrongAddress(f *probe.Facts, trouble string) Verdict {
	d, good := f.DNS, f.Elsewhere.Addr.Addr()
	bad := addrList(d.System.Addrs)
	if len(d.Pinned) > 0 {
		return notDNS("hosts-file", "It's your hosts file.",
			fmt.Sprintf("%s sends %s to %s, which %s. DNS says %s, and that one works.", d.HostsFile, f.Target.Display, bad, trouble, good),
			You, fmt.Sprintf("remove the line with %s from %s", f.Target.Display, d.HostsFile))
	}
	source := "others"
	for _, a := range d.Public {
		if slices.Contains(a.Addrs, good) {
			source = a.Server.IP()
			break
		}
	}
	return isDNS("wrong-address", "Yours gives out the wrong address.",
		fmt.Sprintf("%s says %s, which %s. %s says %s, and that one works.", resolverName(d), bad, trouble, upperFirst(source), good),
		Network, flushDNS(), "or "+switchDNS(), "if the site just moved: the old address stays until its TTL runs out")
}

// hangsUp covers servers that accept a connection and drop it at once.
func hangsUp(f *probe.Facts) Verdict {
	port := f.Target.Port
	if here(f) {
		return notDNS("hangs-up", "Something accepts the connection and hangs up.",
			fmt.Sprintf("Port %d is open, but the other side closes it at once. Docker does that when the app inside the container is not listening, or listens on 127.0.0.1 only.", port),
			You, "make the app inside the container listen on 0.0.0.0", "check that the container's port matches the published one: docker ps")
	}
	return notDNS("hangs-up", "The server accepts the connection and hangs up.",
		fmt.Sprintf("Port %d of %s is open, but the connection is closed before a single byte arrives. A load balancer without a healthy backend does that, and so do servers that ban addresses.", port, f.Target.Display),
		Server, "check the service behind the port, and whether it blocks your address")
}

func judgeProxy(f *probe.Facts) Verdict { return proxyVerdict(f, f.Proxy.Status) }

// proxyVerdict explains a proxy that is broken or answered with status.
func proxyVerdict(f *probe.Facts, status int) Verdict {
	x, host := f.Proxy, f.Target.Display
	without := ""
	unset := "go without it: " + unsetVar(x.Var)
	if x.Direct {
		without = " Without the proxy the connection works."
	}
	who := Network
	if x.Local {
		who = You
	}
	setting := fmt.Sprintf("%s points to %s", x.Var, x.URL)
	switch {
	case !x.Resolved:
		return notDNS("proxy-unknown", "It's your proxy setting.",
			setting+", a name that does not exist here. Did you leave the office network?"+without, You,
			unset, "or connect to the network the proxy belongs to")
	case x.Kind == neterr.Refused:
		return notDNS("proxy-down", "Your proxy is not running.",
			setting+", and nothing listens there."+without, You, "start the proxy", "or "+unset)
	case x.Kind != neterr.None:
		return notDNS("proxy-down", "Your proxy doesn't answer.",
			setting+", which does not respond."+without, who, "check the proxy", "or "+unset)
	case status == 407:
		return notDNS("proxy-login", "Your proxy wants a password.",
			setting+", which asks for a login."+without, You,
			fmt.Sprintf("put it into the setting: %s=http://user:password@proxy:port", x.Var))
	case status/100 == 5:
		return notDNS("proxy-no-way", "Your proxy can't reach the site.",
			fmt.Sprintf("%s, which answers %s.%s", setting, statusText(status), without), who,
			"check the proxy's own DNS and internet connection", "or "+unset)
	}
	return notDNS("proxy-refuses", "Your proxy doesn't allow this site.",
		fmt.Sprintf("%s, which answers %s.%s", setting, statusText(status), without), Network,
		"ask whoever runs the proxy to allow "+host)
}
