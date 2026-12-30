package verdict

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"

	"github.com/bartlomiejBabij-dev/isitdns/internal/dns"
)

// Platform decides which commands are suggested: a GOOS value, or "wsl". Tests
// set it, so that they see the same advice everywhere.
var Platform = platform()

func platform() string {
	if os.Getenv("WSL_DISTRO_NAME") != "" {
		return "wsl"
	}
	return runtime.GOOS
}

func flushDNS() string {
	switch Platform {
	case "darwin":
		return "flush DNS: sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder"
	case "windows":
		return "clear the DNS cache: ipconfig /flushdns"
	}
	return "clear the DNS cache: resolvectl flush-caches"
}

func switchDNS() string {
	if Platform == "darwin" {
		return "use another DNS server: networksetup -setdnsservers Wi-Fi 1.1.1.1"
	}
	return "use another DNS server, for example 1.1.1.1"
}

func restartNetwork() string {
	if Platform == "wsl" {
		return "restart WSL, from Windows: wsl --shutdown"
	}
	return "restart the router, or reconnect the VPN"
}

func syncClock() string {
	switch Platform {
	case "darwin":
		return "set it from the network: sudo sntp -sS time.apple.com"
	case "windows":
		return "set it from the network: w32tm /resync"
	case "wsl":
		return "set it from Windows' clock: sudo hwclock -s"
	}
	return "set it from the network: sudo timedatectl set-ntp true"
}

func unsetVar(name string) string {
	if Platform == "windows" {
		return "set " + name + "="
	}
	return "unset " + name
}

func restartResolver(s dns.Server) string {
	ap, _ := netip.ParseAddrPort(s.Addr)
	switch ap.Addr().String() {
	case "127.0.0.53", "127.0.0.54":
		return "restart it: sudo systemctl restart systemd-resolved"
	case "127.0.0.11":
		return "restart the container; 127.0.0.11 is Docker's built-in DNS server"
	}
	return "restart the DNS service on this machine (dnsmasq, Pi-hole, VPN client)"
}

// services names what usually lives on a port.
var services = map[int]string{
	22: "SSH", 25: "the mail server", 80: "the web server", 443: "the web server", 465: "the mail server",
	587: "the mail server", 1433: "SQL Server", 1521: "Oracle", 1883: "the MQTT broker", 2181: "ZooKeeper",
	2375: "Docker", 2376: "Docker", 3306: "MySQL", 4222: "NATS", 5432: "PostgreSQL", 5672: "RabbitMQ",
	6379: "Redis", 6443: "the Kubernetes API", 8123: "ClickHouse", 9000: "the service", 9042: "Cassandra",
	9092: "Kafka", 9200: "Elasticsearch", 11211: "Memcached", 11434: "Ollama", 27017: "MongoDB",
}

func serviceName(port int) string {
	if name := services[port]; name != "" {
		return name
	}
	return "the service"
}

func startService(port int) string {
	switch port {
	case 1433, 1521, 1883, 2181, 3306, 4222, 5432, 5672, 6379, 8123, 9042, 9092, 9200, 11211, 27017:
		return fmt.Sprintf("start %s, for example: docker compose up -d", services[port])
	case 2375, 2376:
		return "start Docker"
	case 11434:
		return "start Ollama: ollama serve"
	}
	return "start it, and check which port it prints"
}
