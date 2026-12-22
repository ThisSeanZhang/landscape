FROM debian:trixie-slim AS runtime

RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends curl iproute2 libelf1t64 openssl python3 udhcpc \
    && rm -rf /var/lib/apt/lists/*

CMD ["sleep", "infinity"]

FROM runtime AS acme-tools
RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends pebble python3-dnslib \
    && rm -rf /var/lib/apt/lists/*

FROM acme-tools AS acme
COPY landscape-webserver /usr/local/bin/

FROM runtime AS dns
RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends python3-dnslib \
    && rm -rf /var/lib/apt/lists/*
COPY landscape-webserver /usr/local/bin/

FROM runtime AS capture-tools
RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends tcpdump \
    && rm -rf /var/lib/apt/lists/*

FROM capture-tools AS dhcp-renew
COPY landscape-webserver /usr/local/bin/

FROM capture-tools AS wan-arp
RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends bpftool \
    && rm -rf /var/lib/apt/lists/*
COPY landscape-webserver /usr/local/bin/

FROM capture-tools AS wan-ns
RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends bpftool python3-scapy \
    && rm -rf /var/lib/apt/lists/*
COPY landscape-webserver /usr/local/bin/

FROM capture-tools AS wan-dhcp-tools
RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends dnsmasq \
    && rm -rf /var/lib/apt/lists/*

FROM wan-dhcp-tools AS wan-dhcp
COPY landscape-webserver /usr/local/bin/

FROM wan-dhcp-tools AS wan-portal
RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends nftables \
    && rm -rf /var/lib/apt/lists/*
COPY landscape-webserver /usr/local/bin/

FROM capture-tools AS pppoe
RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends pppoe ppp \
    && rm -rf /var/lib/apt/lists/*

COPY landscape-webserver /usr/local/bin/

FROM pppoe AS pppoe-xdp
COPY --from=wan-ns /usr/lib/python3/dist-packages/scapy /usr/lib/python3/dist-packages/scapy

FROM pppoe AS pppoe-dns
COPY --from=dns /usr/lib/python3/dist-packages/dnslib /usr/lib/python3/dist-packages/dnslib

FROM capture-tools AS pppoe-doh
RUN --mount=type=secret,id=resolver,target=/etc/resolv.conf,mode=0444 \
    apt-get update -o APT::Update::Error-Mode=any \
    && apt-get install -y --no-install-recommends pppoe ppp python3-dnslib python3-h2 \
    && rm -rf /var/lib/apt/lists/*
COPY landscape-webserver /usr/local/bin/

FROM runtime AS lab
COPY landscape-webserver /usr/local/bin/

FROM lab AS container-flow
COPY redirect_demo_server /usr/local/bin/
