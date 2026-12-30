# Every answer isitdns can give

Real output from a [fake internet](../tests/lab) that is broken in one way at a time.
Written by `make docs`, checked by `make test`.

## It's DNS

### `not-registered`

The domain does not exist, often because of a typo. Exit code 53.

```console
$ isitdns gihtub.com

  gihtub.com

  ✗  DNS    no such name                                       5 ms
            192.168.1.1  yours       no such name              5 ms
            1.1.1.1      Cloudflare  no such name             34 ms
            8.8.8.8      Google      no such name             22 ms
            9.9.9.9      Quad9       no such name             35 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. That domain doesn't exist.

  Nobody has registered gihtub.com, or the registration has lapsed.

  Who   you, if it is a typo; otherwise its owner
  Fix   did you mean github.com?
        if it is yours: renew it at the registrar
```

### `no-such-record`

The domain exists, this name in it does not. Exit code 53.

```console
$ isitdns staging.example.com

  staging.example.com

  ✗  DNS    no such name                                       4 ms
            192.168.1.1  yours       no such name              4 ms
            1.1.1.1      Cloudflare  no such name             24 ms
            8.8.8.8      Google      no such name             22 ms
            9.9.9.9      Quad9       no such name             25 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. There is no record for that name.

  The domain example.com exists, but it has no “staging”.

  Who   the domain's owner, not you
  Fix   check the spelling
        if it is yours, add it, then: isitdns --wait 10m staging.example.com
```

### `no-such-tld`

The ending does not exist. Exit code 53.

```console
$ isitdns https://example.con/login

  https://example.con/login

  ✗  DNS    no such name                                      37 ms
            192.168.1.1  yours       no such name             37 ms
            1.1.1.1      Cloudflare  no such name             46 ms
            8.8.8.8      Google      no such name             44 ms
            9.9.9.9      Quad9       no such name             46 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. There are no .con domains.

  “.con” is not an ending that exists.

  Who   you: this can be fixed on this machine
  Fix   did you mean example.com?
```

### `no-address`

The name exists, but it has no address. Exit code 53.

```console
$ isitdns mail.example.com

  mail.example.com

  ✗  DNS    no address                                        22 ms
            192.168.1.1  yours       no address               22 ms
            1.1.1.1      Cloudflare  no address               42 ms
            8.8.8.8      Google      no address               41 ms
            9.9.9.9      Quad9       no address               31 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. The name exists but has no address.

  mail.example.com has neither an A nor an AAAA record.

  Who   the domain's owner, not you
  Fix   the owner has to add one
        or use the right subdomain, often www.example.com
```

### `dangling-alias`

A CNAME record points to something that was deleted. Exit code 53.

```console
$ isitdns docs.example.com

  docs.example.com

  ✗  DNS    no such name                                       5 ms
            192.168.1.1  yours       no such name              5 ms
            1.1.1.1      Cloudflare  no such name             34 ms
            8.8.8.8      Google      no such name             21 ms
            9.9.9.9      Quad9       no such name             34 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. The name points to something that is gone.

  docs.example.com is an alias (CNAME) of acme-docs.github.io, which does not
  exist.

  Who   the domain's owner, not you
  Fix   the owner has to update or delete the CNAME record
```

### `no-such-name`

Nobody knows the name, and nobody says more. Exit code 53.

```console
$ isitdns --private wiki.example.com

  wiki.example.com

  ✗  DNS    no such name                                       5 ms
            192.168.1.1  yours  no such name                   5 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. That name doesn't exist.

  Your DNS server 192.168.1.1 does not know wiki.example.com.

  Who   you, if it is a typo; otherwise its owner
  Fix   check the spelling
        or connect to the VPN if it is an internal name
```

### `short-name`

A service name from Docker Compose or Kubernetes, used outside of it. Exit code 53.

```console
$ isitdns postgres://app:secret@db:5432/shop

  db:5432

  ✗  DNS    no such name                                      37 ms
  ·  TCP    not checked

  It's DNS. “db” is not a public name.

  A single word like this only works inside a Docker Compose or Kubernetes
  network, or with an entry in the hosts file.

  Who   you: this can be fixed on this machine
  Fix   from your own machine: use localhost:5432 and publish the port
        in a container: “db” has to be a service name on the same network
```

### `private-name`

An internal name, without the VPN. Exit code 53.

```console
$ isitdns https://wiki.corp/start

  https://wiki.corp/start

  ✗  DNS    no such name                                      37 ms
            192.168.1.1  yours  no such name                  37 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. This name only exists inside a private network.

  Public DNS has no .corp names, and your DNS server 192.168.1.1 does not know
  this one.

  Who   your network, not the server
  Fix   connect to the VPN or the network it belongs to
        or check the spelling
```

### `private-name`

The company's package registry, without the VPN. Exit code 53.

```console
$ npm install 2>&1 | isitdns
npm error code ENOTFOUND
npm error syscall getaddrinfo
npm error errno ENOTFOUND
npm error network request to https://npm.acme.internal/left-pad failed, reason: getaddrinfo ENOTFOUND npm.acme.internal
npm error network This is a problem related to network connectivity.
npm error network In most cases you are behind a proxy or have bad network settings.
npm error network
npm error network If you are behind a proxy, please make sure that the
npm error network 'proxy' config is set properly.  See: 'npm help config'

  https://npm.acme.internal/left-pad

  ✗  DNS    no such name                                      23 ms
            192.168.1.1  yours  no such name                  36 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. This name only exists inside a private network.

  Public DNS has no .internal names, and your DNS server 192.168.1.1 does not
  know this one.

  Who   your network, not the server
  Fix   connect to the VPN or the network it belongs to
        or check the spelling
```

### `private-name`

A device in the local network that is not there. Exit code 53.

```console
$ isitdns printer.local

  printer.local

  ✗  DNS    no such name                                       6 ms
            192.168.1.1  yours  no such name                   5 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. No device with that name answers.

  Names ending in .local are announced by devices on the same network.

  Who   your network, not the server
  Fix   check that the device is on and connected to the same Wi-Fi
```

### `resolver-outdated`

Your DNS server still remembers that the name did not exist. Exit code 53.

```console
$ isitdns api.example.com

  api.example.com

  ✗  DNS    no such name                                       5 ms
            192.168.1.1  yours       no such name              5 ms
            1.1.1.1      Cloudflare  203.0.113.20             35 ms
            8.8.8.8      Google      203.0.113.20             21 ms
            9.9.9.9      Quad9       203.0.113.20             35 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. Yours doesn't know this name, others do.

  Your DNS server 192.168.1.1 says it does not exist. 1.1.1.1 says
  203.0.113.20. Your DNS server is either filtering or still remembers a time
  before the name was created.

  Who   your network, not the server
  Fix   clear the DNS cache: resolvectl flush-caches
        or use another DNS server, for example 1.1.1.1
```

### `wrong-address`

Your DNS server hands out an old address. Exit code 53.

```console
$ isitdns shop.example.com

  shop.example.com

  ✗  DNS    198.51.100.9, others say 203.0.113.20              4 ms
            192.168.1.1  yours       198.51.100.9              4 ms
            1.1.1.1      Cloudflare  203.0.113.20             35 ms
            8.8.8.8      Google      203.0.113.20             21 ms
            9.9.9.9      Quad9       203.0.113.20             36 ms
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

### `dns-blocked`

A filter such as Pi-hole blocks the name. Exit code 53.

```console
$ isitdns telemetry.example.com

  telemetry.example.com

  ✗  DNS    blocked, answered with 0.0.0.0 and ::              6 ms
            192.168.1.1  yours       0.0.0.0 and ::            6 ms
            1.1.1.1      Cloudflare  203.0.113.20             28 ms
            8.8.8.8      Google      203.0.113.20             26 ms
            9.9.9.9      Quad9       203.0.113.20             28 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. Your DNS server blocks this name.

  Your DNS server 192.168.1.1 answers 0.0.0.0 and ::, an address that leads
  nowhere. Ad blockers and parental filters do that. The real address is
  203.0.113.20.

  Who   your network, not the server
  Fix   allow telemetry.example.com in your DNS filter, such as Pi-hole
        or use another DNS server, for example 1.1.1.1
```

### `resolver-down`

Your DNS server is dead. Exit code 53.

```console
$ isitdns example.com

  example.com

  ✗  DNS    192.168.1.1 does not answer                       2.0 s
            192.168.1.1  yours       no answer                2.0 s
            1.1.1.1      Cloudflare  203.0.113.7              26 ms
            8.8.8.8      Google      203.0.113.7              20 ms
            9.9.9.9      Quad9       203.0.113.7              24 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. Your DNS server doesn't answer.

  Your DNS server 192.168.1.1 does not answer. 1.1.1.1 does, and says
  203.0.113.7.

  Who   your network, not the server
  Fix   restart the router, or reconnect the VPN
        or use another DNS server, for example 1.1.1.1
```

### `resolver-down`

The DNS service of your own machine is dead. Exit code 53.

```console
$ isitdns example.com

  example.com

  ✗  DNS    127.0.0.53 is not running                         <1 ms
            127.0.0.53  yours       not running               <1 ms
            1.1.1.1     Cloudflare  203.0.113.7               25 ms
            8.8.8.8     Google      203.0.113.7               19 ms
            9.9.9.9     Quad9       203.0.113.7               25 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. Your DNS server doesn't answer.

  Your DNS server 127.0.0.53 is not running. 1.1.1.1 does, and says
  203.0.113.7.

  Who   you: this can be fixed on this machine
  Fix   restart it: sudo systemctl restart systemd-resolved
        or use another DNS server, for example 1.1.1.1
```

### `resolver-failing`

Your DNS server cannot look up the name, others can. Exit code 53.

```console
$ isitdns example.com

  example.com

  ✗  DNS    lookup failed                                      6 ms
            192.168.1.1  yours       lookup failed             5 ms
            1.1.1.1      Cloudflare  203.0.113.7              25 ms
            8.8.8.8      Google      203.0.113.7              20 ms
            9.9.9.9      Quad9       203.0.113.7              28 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. Yours fails, others work.

  Your DNS server 192.168.1.1 cannot look up this name. 1.1.1.1 has no
  trouble: 203.0.113.7.

  Who   your network, not the server
  Fix   clear the DNS cache: resolvectl flush-caches
        or use another DNS server, for example 1.1.1.1
```

### `nameservers-down`

The name servers of the domain are broken. Exit code 53.

```console
$ isitdns example.com

  example.com

  ✗  DNS    lookup failed                                      5 ms
            192.168.1.1  yours       name servers do not answer      5 ms
            1.1.1.1      Cloudflare  name servers do not answer     25 ms
            8.8.8.8      Google      name servers do not answer     20 ms
            9.9.9.9      Quad9       name servers do not answer     25 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. The domain's own name servers are broken.

  No DNS server gets a usable answer from them. The reason given: name servers
  do not answer.

  Who   the domain's owner, not you
  Fix   the owner has to check the name servers: dig +trace NS example.com
```

### `dnssec-broken`

The domain's DNSSEC signatures are broken. Exit code 53.

```console
$ isitdns dnssec-failed.org

  dnssec-failed.org

  ✗  DNS    lookup failed                                      4 ms
            192.168.1.1  yours       DNSSEC key missing        4 ms
            1.1.1.1      Cloudflare  DNSSEC key missing       25 ms
            8.8.8.8      Google      DNSSEC key missing       19 ms
            9.9.9.9      Quad9       DNSSEC key missing       25 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's DNS. The domain's DNSSEC signatures are broken.

  DNS servers that check signatures refuse to answer (DNSSEC key missing).
  Without the check the address is 203.0.113.44.

  Who   the domain's owner, not you
  Fix   the owner has to re-sign the zone or remove its DS record
```

### `no-srv-record`

Your DNS server cannot handle the SRV record behind mongodb+srv://. Exit code 53.

```console
$ isitdns mongodb+srv://cluster0.ab1cd.mongodb.net/shop

  mongodb+srv://cluster0.ab1cd.mongodb.net

  ✗  DNS    no such name                                       4 ms
            192.168.1.1  yours       no such name              4 ms
            1.1.1.1      Cloudflare  2 servers                25 ms
            8.8.8.8      Google      2 servers                18 ms
            9.9.9.9      Quad9       2 servers                25 ms
  ·  TCP    not checked
  ·  TLS    not checked

  It's DNS. Yours drops SRV records, others don't.

  Your DNS server 192.168.1.1 has no answer for
  _mongodb._tcp.cluster0.ab1cd.mongodb.net, 1.1.1.1 lists 2 servers.

  Who   your network, not the server
  Fix   use another DNS server, for example 1.1.1.1
        or use the long form, which needs no SRV record: mongodb://host1,…
```

### `no-srv-record`

The cluster behind mongodb+srv:// does not exist. Exit code 53.

```console
$ isitdns mongodb+srv://cluster9.ab1cd.mongodb.net

  mongodb+srv://cluster9.ab1cd.mongodb.net

  ✗  DNS    no such name                                       4 ms
            192.168.1.1  yours       no such name              4 ms
            1.1.1.1      Cloudflare  no such name             25 ms
            8.8.8.8      Google      no such name             18 ms
            9.9.9.9      Quad9       no such name             25 ms
  ·  TCP    not checked
  ·  TLS    not checked

  It's DNS. The cluster address doesn't exist.

  There is no SRV record _mongodb._tcp.cluster9.ab1cd.mongodb.net.

  Who   you, if it is a typo; otherwise its owner
  Fix   copy the connection string again from the database provider
        check that the cluster was not deleted or paused
```

### `slow-dns`

The first DNS server is dead, so every lookup waits for it. Exit code 0.

```console
$ isitdns example.com

  example.com

  !  DNS    203.0.113.7                                       2.0 s
            192.168.1.2  yours       no answer                2.0 s
            192.168.1.1  yours       203.0.113.7               5 ms
            1.1.1.1      Cloudflare  203.0.113.7              25 ms
            8.8.8.8      Google      203.0.113.7              18 ms
            9.9.9.9      Quad9       203.0.113.7              25 ms
  ✓  TCP    port 443 is open                                  31 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  ✓  HTTP   200 OK                                            60 ms

  It's DNS. It works, but slowly.

  Looking up the name took 2.0 s. The first DNS server, 192.168.1.2, is dead,
  so every program waits for it before trying 192.168.1.1.

  Who   your network, not the server
  Fix   remove 192.168.1.2 from the network settings
```

## It's not DNS, it's this machine

### `offline`

No network at all. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✗  DNS    192.168.1.1 cannot be reached                     <1 ms
            192.168.1.1  yours       unreachable              <1 ms
            1.1.1.1      Cloudflare  unreachable              <1 ms
            8.8.8.8      Google      unreachable              <1 ms
            9.9.9.9      Quad9       unreachable              <1 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. You're offline.

  This machine has no route to the internet.

  Who   you: this can be fixed on this machine
  Fix   check Wi-Fi, the cable or the VPN
```

### `no-internet`

The router is there, the internet is not. Exit code 1.

```console
$ isitdns

  your internet connection

  ✗  DNS    lookup failed                                      5 ms
            192.168.1.1  yours  lookup failed                  5 ms
  ·  TCP    not checked
  ·  HTTP   not checked

  It's not DNS. Your internet connection is down.

  This machine is connected to a network (192.168.1.23), but nothing beyond it
  answers.

  Who   your network, not the server
  Fix   restart the router
        or try another network, such as a phone hotspot
        if a VPN is on, reconnect it
```

### `login-page`

A hotel or train network wants you to sign in. Exit code 1.

```console
$ isitdns

  your internet connection

  ✓  DNS    104.16.132.229                                     5 ms
  ✓  TCP    port 80 is open                                   26 ms
  ✗  HTTP   302 Found                                         24 ms

  It's not DNS. A login page is in the way.

  This network wants you to sign in first, like in a hotel, a train or a café.

  Who   your network, not the server
  Fix   open http://neverssl.com in a browser and sign in
```

### `hosts-file`

A forgotten line in the hosts file. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✗  DNS    10.0.0.5 (from /etc/hosts), others say 203.0.113.7     <1 ms
            192.168.1.1  yours       203.0.113.7               4 ms
            1.1.1.1      Cloudflare  203.0.113.7              25 ms
            8.8.8.8      Google      203.0.113.7              18 ms
            9.9.9.9      Quad9       203.0.113.7              24 ms
  ✗  TCP    no answer on port 443                             1.0 s
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. It's your hosts file.

  /etc/hosts sends example.com to 10.0.0.5, which does not answer. DNS says
  203.0.113.7, and that one works.

  Who   you: this can be fixed on this machine
  Fix   remove the line with example.com from /etc/hosts
```

### `hosts-file`

An ad blocker that works with the hosts file. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✗  DNS    blocked, answered with 0.0.0.0                    <1 ms
            192.168.1.1  yours       203.0.113.7               4 ms
            1.1.1.1      Cloudflare  203.0.113.7              24 ms
            8.8.8.8      Google      203.0.113.7              18 ms
            9.9.9.9      Quad9       203.0.113.7              24 ms
  ·  TCP    not checked
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. Your hosts file blocks this name.

  /etc/hosts sends example.com to 0.0.0.0, an address that leads nowhere.

  Who   you: this can be fixed on this machine
  Fix   remove the line with example.com from /etc/hosts
```

### `port-closed`

The service on your own machine is not running. Exit code 1.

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

### `port-closed`

An error page that keeps quiet about the port. Exit code 1.

```console
$ isitdns localhost refused to connect.

  http://localhost

  ✓  DNS    127.0.0.1 and ::1                                 <1 ms
  ✗  TCP    port 80 is closed                                 <1 ms
            127.0.0.1  refuses the connection                 <1 ms
            ::1        refuses the connection                 <1 ms
  ·  HTTP   not checked

  It's not DNS. Nothing on this machine listens on port 80.

  localhost refuses the connection, so the web server is not running, or it
  uses another port.

  Who   you: this can be fixed on this machine
  Fix   name the port your app uses, for example: isitdns localhost:3000
        in a container, localhost is the container itself: use the service name
```

### `localhost-family`

The server listens on one of the two localhosts only. Exit code 0.

```console
$ isitdns localhost:3000

  http://localhost:3000

  ✓  DNS    127.0.0.1 and ::1                                 <1 ms
  !  TCP    port 3000 is open on ::1 only                     <1 ms
            127.0.0.1  refuses the connection                 <1 ms
            ::1        open                                   <1 ms
  ✓  HTTP   200 OK                                            <1 ms

  It's not DNS. It works on ::1, but not on 127.0.0.1.

  “localhost” means both. Programs that try IPv4 first get “connection
  refused”.

  Who   you: this can be fixed on this machine
  Fix   use [::1] instead of localhost
        or make the server listen on both addresses
```

### `hangs-up`

The port of a container is published, but nothing listens inside. Exit code 1.

```console
$ isitdns localhost:5432

  localhost:5432

  ✓  DNS    127.0.0.1 and ::1                                 <1 ms
  ✗  TCP    port 5432 is open, but the server hangs up        <1 ms

  It's not DNS. Something accepts the connection and hangs up.

  Port 5432 is open, but the other side closes it at once. Docker does that
  when the app inside the container is not listening, or listens on 127.0.0.1
  only.

  Who   you: this can be fixed on this machine
  Fix   make the app inside the container listen on 0.0.0.0
        check that the container's port matches the published one: docker ps
```

### `port-taken`

The AirPlay Receiver of macOS occupies the port. Exit code 1.

```console
$ isitdns localhost:5000

  http://localhost:5000

  ✓  DNS    127.0.0.1 and ::1                                 <1 ms
  ✓  TCP    port 5000 is open                                 <1 ms
  ✗  HTTP   403 Forbidden                                     <1 ms

  It's not DNS. macOS sits on port 5000.

  The answer comes from the AirPlay Receiver, not from your app.

  Who   you: this can be fixed on this machine
  Fix   let your app use another port
        or turn AirPlay off: System Settings > General > AirDrop & Handoff
```

### `blocked-locally`

A firewall or sandbox on your machine forbids the connection. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        5 ms
  ✗  TCP    port 443 is off limits for this machine           <1 ms
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. This machine does not allow the connection.

  The operating system refused to connect to 203.0.113.7.

  Who   you: this can be fixed on this machine
  Fix   check the local firewall or sandbox
```

### `clock`

Your clock is wrong, so good certificates look expired. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✗  TLS    certificate expired 10 months ago                 33 ms
  ·  HTTP   not checked

  It's not DNS. It's your clock.

  This machine believes it is 15 June 2027, but it is 15 June 2026. That makes
  good certificates look bad.

  Who   you: this can be fixed on this machine
  Fix   set it from the network: sudo timedatectl set-ntp true
```

### `clock-skew`

Your clock is a bit off. Exit code 0.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 59 days, TLS 1.3, Let's Encrypt         33 ms
  ✓  HTTP   200 OK                                            61 ms

  It's not DNS. It works, but your clock is wrong.

  This machine is 47 minutes ahead. Logins, tokens and one-time codes may
  fail.

  Who   you: this can be fixed on this machine
  Fix   set it from the network: sudo timedatectl set-ntp true
```

### `atlas-access-list`

MongoDB Atlas does not know your address. Exit code 1.

```console
$ isitdns mongodb+srv://cluster0.ab1cd.mongodb.net/shop

  mongodb+srv://cluster0.ab1cd.mongodb.net

  ✓  DNS    203.0.113.30                                       4 ms
  ✓  TCP    port 27017 is open                                27 ms
  ✗  TLS    handshake refused                                 28 ms

  It's not DNS. MongoDB Atlas doesn't let your address in.

  Atlas cuts off everybody who is not on the project's IP access list, with an
  error that looks like a TLS problem.

  Who   whoever manages the Atlas project
  Fix   add your address in Atlas: Network Access > Add IP Address
```

## It's not DNS, it's your network

### `private-address`

The server lives in a private network, and you are not in it. Exit code 1.

```console
$ isitdns postgres://db.example.com/shop

  db.example.com:5432

  ✓  DNS    10.20.30.40                                        4 ms
  ✗  TCP    no answer on port 5432                            1.0 s

  It's not DNS. You're outside the network it lives in.

  10.20.30.40 is a private address, and nothing answers there from here.

  Who   your network, not the server
  Fix   connect or reconnect the VPN
        already inside? check that the machine is on and port 5432 is open
```

### `ipv6-only`

The server has only an IPv6 address, and you have only IPv4. Exit code 1.

```console
$ isitdns example.net

  example.net

  ✓  DNS    2001:db8::7                                        5 ms
  ✗  TCP    no route to the server                            <1 ms
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. It's IPv6.

  example.net has only an IPv6 address, and your network speaks IPv4 only.

  Who   your network, not the server
  Fix   use a network with IPv6
        or ask the site to add an IPv4 address (A record)
```

### `ipv6-broken`

Your network offers IPv6 that leads nowhere. Exit code 0.

```console
$ isitdns example.net

  example.net

  ✓  DNS    203.0.113.20 and 2001:db8::7                       6 ms
  !  TCP    port 443 is open on 1 of 2 addresses              22 ms
            203.0.113.20  open                                22 ms
            2001:db8::7   does not answer                     1.0 s
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         22 ms
  ✓  HTTP   200 OK                                            43 ms

  It's not DNS. It works, but IPv6 is broken.

  Your network offers IPv6, but nothing gets through. Programs stall before
  they fall back to IPv4.

  Who   your network, not the server
  Fix   restart the router, or turn IPv6 off for this connection
```

### `no-route`

Your network does not know the way. Exit code 1.

```console
$ isitdns 198.51.100.9:22

  198.51.100.9:22

  ·  DNS    not needed, this is an address
  ✗  TCP    no route to the server                            <1 ms

  It's not DNS. There is no route to the server.

  198.51.100.9 cannot be reached from this network at all.

  Who   your network, not the server
  Fix   check the VPN and routing
        or try another network
```

### `ssh-blocked`

The office or hotel network blocks SSH, so git cannot reach GitHub. Exit code 1.

```console
$ git push 2>&1 | isitdns
ssh: connect to host github.com port 22: Connection timed out
fatal: Could not read from remote repository.

Please make sure you have the correct access rights
and the repository exists.

  github.com:22

  ✓  DNS    140.82.121.4                                       4 ms
  ✗  TCP    no answer on port 22                              1.0 s

  It's not DNS. Your network blocks SSH.

  github.com accepts SSH from anywhere, but nothing gets through to its port
  22 from here. Companies and hotels often block it. It takes SSH on port 443
  as well, at ssh.github.com.

  Who   your network, not the server
  Fix   in ~/.ssh/config: Host github.com, Hostname ssh.github.com, Port 443
        or use the https:// address of the repository
```

### `smtp-blocked`

Providers block the port that spammers love. Exit code 1.

```console
$ isitdns smtp://mail.example.com

  mail.example.com:25

  ✓  DNS    203.0.113.25                                       5 ms
  ✗  TCP    no answer on port 25                              1.0 s

  It's not DNS. Your provider blocks port 25.

  Home connections and clouds such as AWS, Google Cloud and Azure block
  outgoing port 25 to stop spam.

  Who   your network, not the server
  Fix   send through port 587 or 465 instead
```

### `tls-filtered`

A firewall cuts the connection when it sees the name of the site. Exit code 1.

```console
$ isitdns news.example.com

  news.example.com

  ✓  DNS    203.0.113.20                                       5 ms
  ✓  TCP    port 443 is open                                  21 ms
  ✗  TLS    connection cut during the handshake               21 ms
  ·  HTTP   not checked

  It's not DNS. Something on the way blocks this site by name.

  The server answers as long as nobody mentions “news.example.com”. As soon as
  the name comes up, the connection dies. Firewalls and censors work like
  that.

  Who   your network, not the server
  Fix   try another network or a VPN
```

### `tls-timeout`

The connection opens and then freezes, typical for a VPN with the wrong MTU. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✗  TLS    no answer to the handshake                        1.0 s
  ·  HTTP   not checked

  It's not DNS. The connection freezes when encryption starts.

  The port is open, but the TLS handshake gets no answer. On a VPN, that
  usually means its packets are too large (MTU).

  Who   your network, not the server
  Fix   on a VPN: lower its MTU to 1280
        otherwise: check the server, it may be overloaded
```

### `tls-intercepted`

The company's proxy re-signs all traffic, and your tools do not trust it. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  31 ms
  ✗  TLS    certificate from an unknown authority             32 ms
  ·  HTTP   not checked

  It's not DNS. Zscaler is reading along.

  The certificate was made by Zscaler, not by the site. Your browser was told
  to accept that; this machine's command-line tools were not.

  Who   your network, not the server
  Fix   get the root certificate from your IT department and install it
        then set NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE or SSL_CERT_FILE to it
```

### `proxy-down`

The proxy from your settings is not running. Exit code 1.

```console
$ isitdns example.com

  example.com

  ·  DNS    left to the proxy
  ✗  PROXY  http://127.0.0.1:8080 refuses the connection      <1 ms
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. Your proxy is not running.

  HTTPS_PROXY points to http://127.0.0.1:8080, and nothing listens there.
  Without the proxy the connection works.

  Who   you: this can be fixed on this machine
  Fix   start the proxy
        or go without it: unset HTTPS_PROXY
```

### `proxy-unknown`

The proxy from your settings exists only in the office. Exit code 1.

```console
$ isitdns example.com

  example.com

  ·  DNS    left to the proxy
  ✗  PROXY  http://proxy.corp:3128 does not exist
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. It's your proxy setting.

  HTTPS_PROXY points to http://proxy.corp:3128, a name that does not exist
  here. Did you leave the office network? Without the proxy the connection
  works.

  Who   you: this can be fixed on this machine
  Fix   go without it: unset HTTPS_PROXY
        or connect to the network the proxy belongs to
```

### `proxy-login`

The proxy wants a password, seen through plain http://. Exit code 1.

```console
$ isitdns http://example.com

  http://example.com

  ·  DNS    left to the proxy
  ✓  PROXY  http://192.168.1.8:3128 lets you through           2 ms
  ✗  HTTP   407 Proxy Authentication Required                  2 ms

  It's not DNS. Your proxy wants a password.

  HTTP_PROXY points to http://192.168.1.8:3128, which asks for a login.

  Who   you: this can be fixed on this machine
  Fix   put it into the setting: HTTP_PROXY=http://user:password@proxy:port
```

### `proxy-login`

The proxy wants a password. Exit code 1.

```console
$ isitdns example.com

  example.com

  ·  DNS    left to the proxy
  ✗  PROXY  http://192.168.1.8:3128 wants a password           4 ms
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. Your proxy wants a password.

  HTTPS_PROXY points to http://192.168.1.8:3128, which asks for a login.
  Without the proxy the connection works.

  Who   you: this can be fixed on this machine
  Fix   put it into the setting: HTTPS_PROXY=http://user:password@proxy:port
```

### `proxy-refuses`

The proxy does not allow the site. Exit code 1.

```console
$ isitdns example.com

  example.com

  ·  DNS    left to the proxy
  ✗  PROXY  http://192.168.1.8:3128 answers 403 Forbidden      4 ms
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. Your proxy doesn't allow this site.

  HTTPS_PROXY points to http://192.168.1.8:3128, which answers 403 Forbidden.
  Without the proxy the connection works.

  Who   your network, not the server
  Fix   ask whoever runs the proxy to allow example.com
```

### `proxy-no-way`

The proxy cannot get there either. Exit code 1.

```console
$ isitdns example.com

  example.com

  ·  DNS    left to the proxy
  ✗  PROXY  http://192.168.1.8:3128 answers 502 Bad Gateway      4 ms
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. Your proxy can't reach the site.

  HTTPS_PROXY points to http://192.168.1.8:3128, which answers 502 Bad
  Gateway. Without the proxy the connection works.

  Who   your network, not the server
  Fix   check the proxy's own DNS and internet connection
        or go without it: unset HTTPS_PROXY
```

## It's not DNS, it's the server

### `port-closed`

The machine is up, the service is not. Exit code 1.

```console
$ isitdns example.com:8080

  http://example.com:8080

  ✓  DNS    203.0.113.7                                        5 ms
  ✗  TCP    port 8080 is closed                               30 ms
  ·  HTTP   not checked

  It's not DNS. Nothing listens on port 8080.

  example.com (203.0.113.7) is up but refuses connections on that port: the
  service is stopped, uses another port, or only accepts connections from its
  own machine.

  Who   the server's side, not you
  Fix   on the server: check that the service runs and listens on 0.0.0.0:8080
```

### `port-filtered`

A firewall in front of the server drops the traffic. Exit code 1.

```console
$ isitdns postgres://example.com/shop

  example.com:5432

  ✓  DNS    203.0.113.7                                        4 ms
  ✗  TCP    no answer on port 5432                            1.0 s

  It's not DNS. A firewall blocks port 5432.

  example.com (203.0.113.7) answers on port 443 but stays silent on 5432. A
  stopped service would refuse; silence means filtering.

  Who   the server's side, not you
  Fix   open port 5432 for your address in the firewall or security group
        or try another network, in case yours filters it
```

### `no-answer`

The server is off. Exit code 1.

```console
$ isitdns example.net

  example.net

  ✓  DNS    198.51.100.9                                       4 ms
  ✗  TCP    no answer on port 443                             1.0 s
  ·  TLS    not checked
  ·  HTTP   not checked

  It's not DNS. The server doesn't answer.

  example.net (198.51.100.9) does not react on port 443: the machine is off,
  or a firewall drops the traffic.

  Who   the server's side, not you
  Fix   check that the server runs, and that its firewall lets you in
        or try another network, in case yours filters it
```

### `flaky`

One of several addresses is dead. Exit code 0.

```console
$ isitdns example.net

  example.net

  ✓  DNS    203.0.113.20 and 203.0.113.21                      4 ms
  !  TCP    port 443 is open on 1 of 2 addresses              21 ms
            203.0.113.20  open                                21 ms
            203.0.113.21  does not answer                     1.0 s
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         22 ms
  ✓  HTTP   200 OK                                            43 ms

  It's not DNS. It works, but only some of the time.

  1 of 2 addresses does not work (203.0.113.21), so some connections hang or
  fail.

  Who   the server's side, not you
  Fix   take the dead address out of DNS, or repair the machine behind it
```

### `hangs-up`

The server drops everybody at the door. Exit code 1.

```console
$ isitdns ssh://git.example.com

  git.example.com:22

  ✓  DNS    203.0.113.20                                       4 ms
  ✗  TCP    port 22 is open, but the server hangs up          22 ms

  It's not DNS. The server accepts the connection and hangs up.

  Port 22 of git.example.com is open, but the connection is closed before a
  single byte arrives. A load balancer without a healthy backend does that,
  and so do servers that ban addresses.

  Who   the server's side, not you
  Fix   check the service behind the port, and whether it blocks your address
```

### `cert-expired`

The certificate has expired. Exit code 1.

```console
$ isitdns expired.badssl.com

  expired.badssl.com

  ✓  DNS    104.154.89.105                                     5 ms
  ✓  TCP    port 443 is open                                  12 ms
  ✗  TLS    certificate expired 11 years ago                  13 ms
  ·  HTTP   not checked

  It's not DNS. The certificate has expired.

  It ran out 11 years ago, on 12 April 2015.

  Who   the server's side, not you
  Fix   renew the certificate on the server
```

### `cert-expiring`

The certificate is about to expire. Exit code 0.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  !  TLS    valid for 9 days, TLS 1.3, Let's Encrypt          31 ms
  ✓  HTTP   200 OK                                            61 ms

  It's not DNS. It works, but not for long.

  The certificate expires in 9 days.

  Who   the server's side, not you
  Fix   renew it on the server: sudo certbot renew
```

### `cert-not-yet-valid`

The certificate was installed too early. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  31 ms
  ✗  TLS    certificate valid from 18 June 2026               31 ms
  ·  HTTP   not checked

  It's not DNS. The certificate isn't valid yet.

  It starts to count in 3 days, on 18 June 2026.

  Who   the server's side, not you
  Fix   wait, or install the previous certificate on the server
```

### `cert-wrong-host`

The certificate belongs to another name. Exit code 1.

```console
$ isitdns https://example.com

  https://example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✗  TLS    certificate is for another name                   31 ms
  ·  HTTP   not checked

  It's not DNS. The certificate belongs to another site.

  The server shows a certificate for www.example.com, not for example.com.

  Who   the server's side, not you
  Fix   use www.example.com, or add example.com to the certificate
```

### `cert-self-signed`

The certificate vouches for itself. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✗  TLS    certificate is self-signed                        32 ms
  ·  HTTP   not checked

  It's not DNS. The certificate is self-signed.

  No authority vouches for it, so programs refuse to trust it.

  Who   the server's side, not you
  Fix   get a free certificate, for example with certbot or Caddy
```

### `cert-unknown-ca`

The certificate comes from an authority this machine does not know. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✗  TLS    certificate from an unknown authority             31 ms
  ·  HTTP   not checked

  It's not DNS. This machine doesn't trust the certificate.

  It was issued by “Acme Corp”, which is not on this machine's list of
  authorities.

  Who   you: this can be fixed on this machine
  Fix   if it is your company's, install its root certificate on this machine
        public site? then be careful: someone may be reading along
```

### `cert-incomplete-chain`

The server sends only half of its certificate, so browsers work and curl does not. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✗  TLS    certificate chain is incomplete                   31 ms
  ·  HTTP   not checked

  It's not DNS. The server forgot half of its certificate.

  It does not send the intermediate certificate “R11”. Browsers quietly fetch
  it; curl, Python, Node and Java do not.

  Who   the server's side, not you
  Fix   configure the full chain on the server (fullchain.pem, not cert.pem)
```

### `tls-too-old`

The server only speaks a version of TLS that nobody accepts any more. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✗  TLS    outdated encryption                               31 ms
  ·  HTTP   not checked

  It's not DNS. The server's encryption is outdated.

  It only speaks TLS 1.1, which modern programs refuse.

  Who   the server's side, not you
  Fix   turn on TLS 1.2 and 1.3 on the server
```

### `tls-cut`

The server hangs up when encryption starts. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✗  TLS    connection cut during the handshake               30 ms
  ·  HTTP   not checked

  It's not DNS. The connection is cut when encryption starts.

  The port is open, but the other side hangs up during the TLS handshake. A
  firewall can do that, or a load balancer without a working backend.

  Who   the server's side, not you
  Fix   check the web server or load balancer behind port 443
        or try another network, in case yours filters it
```

### `tls-rejected`

The server refuses to encrypt. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✗  TLS    handshake refused                                 31 ms
  ·  HTTP   not checked

  It's not DNS. The server refuses the encrypted connection.

  It says: handshake failure.

  Who   the server's side, not you
  Fix   check that the server has a certificate for example.com
        and that its TLS settings are sane
```

### `plain-http`

https:// was used on a port that speaks http://. Exit code 1.

```console
$ isitdns https://example.com:8080/health

  https://example.com:8080/health

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 8080 is open                                 30 ms
  ✗  TLS    this port speaks plain HTTP                       30 ms
  ·  HTTP   not checked

  It's not DNS. There is no HTTPS on that port.

  Port 8080 of example.com speaks plain HTTP.

  Who   you: this can be fixed on this machine
  Fix   use http://example.com:8080/health
```

### `needs-https`

http:// was used on a port that speaks https://. Exit code 1.

```console
$ isitdns http://example.com:8443/health

  http://example.com:8443/health

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 8443 is open                                 31 ms
  ✗  HTTP   this port wants HTTPS                             31 ms

  It's not DNS. That port wants HTTPS.

  Port 8443 of example.com speaks TLS, and you asked it in plain HTTP.

  Who   you: this can be fixed on this machine
  Fix   use https://example.com:8443/health
```

### `not-tls`

Encryption is switched on for a service that has none. Exit code 1.

```console
$ isitdns rediss://cache.example.com:6379

  cache.example.com:6379

  ✓  DNS    203.0.113.20                                       4 ms
  ✓  TCP    port 6379 is open                                 21 ms
  ✗  TLS    this port does not speak TLS                      21 ms

  It's not DNS. Port 6379 doesn't speak TLS.

  The server answers, but not with an encrypted connection.

  Who   you: this can be fixed on this machine
  Fix   turn TLS off in the connection settings, or on in the server
```

### `no-https`

The site has no HTTPS. Exit code 0.

```console
$ isitdns example.net

  example.net

  ✓  DNS    203.0.113.20                                       4 ms
  ✓  TCP    port 80 is open                                   21 ms
  ✓  HTTP   200 OK                                            21 ms

  It's not DNS. It works, but only over plain http://.

  Nothing answers on port 443 of example.net, only on port 80.

  Who   the server's side, not you
  Fix   use http://example.net
        or enable HTTPS on the server
```

### `client-cert`

The server wants a certificate from you, too. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  ✗  HTTP   client certificate required                       30 ms

  It's not DNS. The server wants a client certificate.

  It only talks to programs that can identify themselves with a certificate of
  their own (mutual TLS).

  Who   you: this can be fixed on this machine
  Fix   curl --cert client.pem --key client.key https://example.com/
```

### `redirect-loop`

http:// and https:// redirect to each other. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         32 ms
  ✗  HTTP   redirects in circles                              30 ms

  It's not DNS. The site redirects in circles.

  After 4 redirects it still points to https://example.com/.

  Who   the server's side, not you
  Fix   behind Cloudflare: set the SSL/TLS mode to Full (strict), not Flexible
        or clear the site's cookies
```

### `no-response`

The application hangs. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  31 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         32 ms
  ✗  HTTP   no response                                       1.9 s

  It's not DNS. The server accepts connections but never answers.

  It took the request and stayed silent for 1.9 s. The application behind it
  hangs or is overloaded.

  Who   the server's side, not you
  Fix   look at the application's logs and load
```

### `empty-reply`

The application crashes on every request. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                       19 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  ✗  HTTP   empty reply                                       60 ms

  It's not DNS. The server hangs up without an answer.

  It accepted the request and closed the connection. The application probably
  crashed.

  Who   the server's side, not you
  Fix   look at the application's logs
```

### `bad-response`

The port belongs to something that is no web server. Exit code 1.

```console
$ isitdns http://cache.example.com:6379

  http://cache.example.com:6379

  ✓  DNS    203.0.113.20                                       4 ms
  ✓  TCP    port 6379 is open                                 21 ms
  ✗  HTTP   not a valid response                              21 ms

  It's not DNS. The server doesn't speak proper HTTP.

  What came back is not an HTTP response: malformed HTTP status code "wrong".

  Who   the server's side, not you
  Fix   check that a web server is behind port 6379
```

### `bad-gateway`

nginx runs, the application behind it does not. Exit code 1.

```console
$ isitdns https://example.com/api/orders?token=secret

  https://example.com/api/orders

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  31 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  ✗  HTTP   502 Bad Gateway                                   60 ms

  It's not DNS. The application behind the web server is down.

  The server answers 502 Bad Gateway: the front door works, what is behind it
  does not.

  Who   the server's side, not you
  Fix   check that the application runs, and where the proxy looks for it
```

### `unavailable`

The server is overloaded or being updated. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  ✗  HTTP   503 Service Unavailable                           61 ms

  It's not DNS. The server is not ready.

  The server answers 503 Service Unavailable: it is overloaded or under
  maintenance. It asks you to come back in 2 minutes.

  Who   the server's side, not you
  Fix   wait a little: isitdns --wait 5m example.com
```

### `cloudflare-error`

Cloudflare works, the server behind it does not. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  ✗  HTTP   522                                               61 ms

  It's not DNS. The server behind Cloudflare is the problem.

  Cloudflare answers with error 522: the server behind it does not answer.

  Who   the server's side, not you
  Fix   check the origin server and its firewall
```

### `server-error`

The application has a bug. Exit code 1.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  31 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         32 ms
  ✗  HTTP   500 Internal Server Error                         61 ms

  It's not DNS. The application is broken.

  The server answers 500 Internal Server Error.

  Who   the server's side, not you
  Fix   look at the application's logs
```

### `slow-server`

The application takes ages. Exit code 0.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  !  HTTP   200 OK                                            3.2 s

  It's not DNS. It works, but the server is slow.

  It took 3.2 s to start answering.

  Who   the server's side, not you
  Fix   look at the application's logs and load
```

## It's not DNS, it's the request

### `http-401`

The server wants credentials. Exit code 0.

```console
$ isitdns https://example.com/v1/models

  https://example.com/v1/models

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  !  HTTP   401 Unauthorized                                  61 ms

  It's not DNS. The connection works, the server says 401.

  401 Unauthorized: it wants you to log in.

  Fix   send credentials
```

### `http-403`

A bot check stands in the way. Exit code 0.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  !  HTTP   403 Forbidden                                     62 ms

  It's not DNS. The connection works, the server says 403.

  403 Forbidden: Cloudflare wants proof that you are human.

  Fix   use a browser; scripts do not get through
```

### `http-404`

The page does not exist. Exit code 0.

```console
$ isitdns https://example.com/typo

  https://example.com/typo

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  31 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  !  HTTP   404 Not Found                                     62 ms

  It's not DNS. The connection works, the server says 404.

  404 Not Found: there is nothing at this address.

  Fix   check the path
```

### `http-429`

You asked too often. Exit code 0.

```console
$ isitdns https://example.com/v1/chat

  https://example.com/v1/chat

  ✓  DNS    203.0.113.7                                        5 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         31 ms
  !  HTTP   429 Too Many Requests                             62 ms

  It's not DNS. The connection works, the server says 429.

  429 Too Many Requests: you sent too many requests.

  Fix   slow down, and try again in 30 seconds
```

## It works

### `ok`

Nothing is wrong. Exit code 0.

```console
$ isitdns example.com

  example.com

  ✓  DNS    203.0.113.7                                        4 ms
  ✓  TCP    port 443 is open                                  30 ms
  ✓  TLS    valid for 60 days, TLS 1.3, Let's Encrypt         32 ms
  ✓  HTTP   200 OK                                            30 ms

  It's not DNS. example.com works from here.
```

### `ok`

Nothing is wrong with your connection. Exit code 0.

```console
$ isitdns

  your internet connection

  ✓  DNS    104.16.132.229                                     4 ms
  ✓  TCP    port 80 is open                                   24 ms
  ✓  HTTP   no login page in the way                          25 ms

  It's not DNS. Your internet connection works.
```
