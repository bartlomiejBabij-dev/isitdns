<h1 align="center">isitdns</h1>

<p align="center">
  <b>Finds out why a connection fails. Usually it's DNS.</b><br>
  One command names the culprit, says whose problem it is, and how to fix it.
</p>

<p align="center">
  <a href="https://github.com/bartlomiejBabij-dev/isitdns/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/bartlomiejBabij-dev/isitdns/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/bartlomiejBabij-dev/isitdns/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/bartlomiejBabij-dev/isitdns"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<p align="center"><i>It's not DNS.<br>There's no way it's DNS.<br>It was DNS.</i></p>

<p align="center"><img src="docs/demo.svg" width="760" alt="npm install fails and blames the proxy settings. Piped into isitdns, the answer is: It's DNS. This name only exists inside a private network, connect to the VPN. Then git push fails and blames the access rights. The answer of isitdns: It's not DNS. Your network blocks SSH, use port 443."></p>

## Quick start

```sh
curl -fsSL https://raw.githubusercontent.com/bartlomiejBabij-dev/isitdns/main/install.sh | sh
isitdns github.com
npm install 2>&1 | isitdns
```

That's a single file of about 7 MB. No dependencies, no root, no account, no configuration. On Windows, or without `curl | sh`? See [Install](#install).

## The problem

Something can't connect. The error says `ENOTFOUND`, `ECONNREFUSED`, `certificate verify failed` or just `fetch failed`. That is what the program noticed, not what is broken.

So out come `ping`, `dig`, `nc`, `openssl s_client` and `curl -v`, each with a riddle for an answer. An hour later it was the VPN. Or a line in the hosts file. Or DNS.

## The solution

`isitdns` does the whole round for you, usually in a second or two, and says in plain words:

- **what** is broken: DNS, your machine, your network, the server, or just the request
- **who** has to fix it, which is often the most useful line of all
- **how**, with the exact command where there is one

## Why isitdns?

- **It reads error messages.** Pipe the output of any program into it, or paste the error in quotes. It knows [what almost 50 programs and libraries print](tests/extract_test.go), from npm, git and docker to psql, kubectl and Chrome, and finds the host that failed.
- **It gives an answer, not data.** Other tools show facts to people who can read them. This one reads them for you.
- **It asks for a second opinion.** Your DNS server is compared with Cloudflare, Google and Quad9. That tells "the domain is gone" from "your DNS server is wrong".
- **It looks where nobody looks:** the hosts file, a forgotten `HTTPS_PROXY`, the login page of a hotel, half-broken IPv6, TLS inspection at work, a clock that is off by an hour.
- **It keeps secrets.** Internal names never go to public DNS servers, passwords in connection strings never show up in a report, and there is no telemetry.
- **It is tested against a broken internet.** More than 80 situations are staged in a [lab on 127.0.0.1](tests/lab), and [the gallery](docs/verdicts.md) shows the real report for each of them.

## Examples

You moved a site to a new server. It works for everybody but you:

```console
$ isitdns shop.example.com

  shop.example.com

  ✗  DNS    198.51.100.9, others say 203.0.113.20              5 ms
            192.168.1.1  yours       198.51.100.9              4 ms
            1.1.1.1      Cloudflare  203.0.113.20             27 ms
            8.8.8.8      Google      203.0.113.20             29 ms
            9.9.9.9      Quad9       203.0.113.20             28 ms
  ✗  TCP    no answer on port 443                             1.0 s
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. Yours gives out the wrong address.

  Your DNS server 192.168.1.1 says 198.51.100.9, which does not answer.
  1.1.1.1 says 203.0.113.20, and that one works.

  Who   your network, not the server
  Fix   clear the DNS cache: resolvectl flush-caches
        or use another DNS server, for example 1.1.1.1
        if the site just moved: the old address stays until its TTL runs out
```

The app can't reach its database:

```console
$ isitdns localhost:5432

  localhost:5432

  ✓  DNS    127.0.0.1 and ::1                                 <1 ms
  ✗  TCP    port 5432 is closed                               <1 ms
            127.0.0.1  refuses the connection                 <1 ms
            ::1        refuses the connection                 <1 ms

  It's not DNS. Nothing on this machine listens on port 5432.

  localhost refuses the connection, so PostgreSQL is not running, or it uses
  another port.

  Who   you: this can be fixed on this machine
  Fix   start PostgreSQL, for example: docker compose up -d
        in a container, localhost is the container itself: use the service name
```

A site that worked for years (this one is real, try it):

```console
$ isitdns expired.badssl.com

  expired.badssl.com

  ✓  DNS    104.154.89.105                                     5 ms
  ✓  TCP    port 443 is open                                  13 ms
  ✗  TLS    certificate expired 11 years ago                  14 ms
  ·  HTTP   not checked

  It's not DNS. The certificate has expired.

  It ran out 11 years ago, on 12 April 2015.

  Who   the server's side, not you
  Fix   renew the certificate on the server
```

And when nothing works at all, ask about your own connection:

```console
$ isitdns

  your internet connection

  ✓  DNS    104.16.132.229                                     5 ms
  ✓  TCP    port 80 is open                                   25 ms
  ✗  HTTP   302 Found                                         24 ms

  It's not DNS. A login page is in the way.

  This network wants you to sign in first, like in a hotel, a train or a café.

  Who   your network, not the server
  Fix   open http://neverssl.com in a browser and sign in
```

It takes hosts, URLs, `host:port`, connection strings such as `postgres://…` or `mongodb+srv://…`, and error messages: `isitdns "dial tcp: lookup db on 127.0.0.11:53: no such host"`.

## What it can tell apart

| | For example |
|---|---|
| **DNS** | typos and unregistered domains, missing records, dangling aliases, internal names without the VPN, Docker service names outside of Docker, a DNS server that is dead, slow, outdated or filtering, broken DNSSEC |
| **Your machine** | no network, a login page, the hosts file, a service that isn't running, a container that listens on the wrong address, AirPlay on port 5000, a wrong clock |
| **Your network** | private addresses without the VPN, blocked ports such as 22 and 25, broken IPv6, a VPN with the wrong MTU, TLS inspection, a proxy that is down or says no |
| **The server** | a closed port, a firewall, certificates that are expired, incomplete, self-signed or for another name, `https://` where only `http://` is spoken, redirect loops, 502, 503 and Cloudflare's 52x |
| **The request** | 401, 403, 404, 429 and bot checks: the connection itself is fine |

[Every answer it can give, with its report →](docs/verdicts.md)

## In scripts and CI

```sh
isitdns --wait 5m https://staging.example.com && ./smoke-tests.sh   # wait for a deployment or a DNS change
isitdns --quiet "$DATABASE_URL"                                     # one line instead of a report
isitdns --json github.com                                           # the whole report for programs
```

| Exit code | |
|---|---|
| 0 | it works |
| 1 | broken, but it's not DNS |
| 2 | bad usage |
| 53 | it's DNS. What else? |

Put `set -o pipefail` in front of `npm ci 2>&1 | isitdns` to let a failed install still fail the build.

## In containers

The image is little more than the program. It can look at the network through the eyes of another container, here one called `web`:

```sh
docker build -t isitdns https://github.com/bartlomiejBabij-dev/isitdns.git#main
docker run --rm --network container:web isitdns db:5432
```

## Privacy

`isitdns` talks to the host you ask about. For comparison it also asks 1.1.1.1, 8.8.8.8 and 9.9.9.9 about public names, checks `cp.cloudflare.com` for login pages, and downloads a missing intermediate certificate from the authority that issued it. `--private` switches all of that off. Then it contacts only your own DNS servers, your proxy if you have one, and the host itself.

## Limits

It sees the connection from where you are, so it can't say whether a site is down for everybody. It checks TCP services only, so no WireGuard and no HTTP/3, and it doesn't go through SOCKS proxies.

## Install

| | |
|---|---|
| Linux, macOS | `curl -fsSL https://raw.githubusercontent.com/bartlomiejBabij-dev/isitdns/main/install.sh \| sh` |
| Windows | `irm https://github.com/bartlomiejBabij-dev/isitdns/releases/latest/download/isitdns-windows-amd64.exe -OutFile isitdns.exe` in PowerShell |
| Go 1.22 or newer | `go install github.com/bartlomiejBabij-dev/isitdns@latest` |
| By hand | download the file for your system from the [latest release](https://github.com/bartlomiejBabij-dev/isitdns/releases/latest) and make it executable: `chmod +x`, on macOS also `xattr -c` |

The [installer](install.sh) checks the SHA-256 of what it downloads and never asks for root. To uninstall, delete the file.

## Contributing

The most welcome contribution is an error message. If `isitdns` doesn't understand what some program prints, or blames the wrong thing, [open an issue](https://github.com/bartlomiejBabij-dev/isitdns/issues/new/choose) and paste it. For pull requests, `make test` needs nothing but Go and takes ten seconds. [CONTRIBUTING.md](CONTRIBUTING.md) explains how it works inside.

If it just saved you an hour, a star helps the next person find it.

## License

[MIT](LICENSE)
