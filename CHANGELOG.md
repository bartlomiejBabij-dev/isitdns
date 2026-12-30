# Changelog

## 0.1.0

The first release. `isitdns` finds out why a connection fails, whose problem that is, and what helps.

- Checks a host, URL, `host:port` or connection string layer by layer: DNS, proxy, TCP, TLS, HTTP.
- Finds the broken host in the output of almost 50 programs and libraries: `npm install 2>&1 | isitdns`.
- Compares your DNS server with Cloudflare, Google and Quad9.
- Notices the hosts file, forgotten proxies, login pages, TLS inspection, broken IPv6 and wrong clocks.
- Waits for things to work with `--wait`, talks to programs with `--json`, and exits with 53 when it's DNS.
- Runs on Linux, macOS and Windows, as a single file.

```sh
curl -fsSL https://raw.githubusercontent.com/bartlomiejBabij-dev/isitdns/main/install.sh | sh
```
