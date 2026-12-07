# Source with the M2 topology primitives, in a fresh private netns only.
setup_dualstack_network() {
    setup_network dualstack || return 1
    ip -4 addr add 203.0.113.2/24 dev direct
    peer_ip -4 addr add 203.0.113.1/24 dev directp
    ip -4 route add default via 203.0.113.1 dev direct src 203.0.113.2 metric 100
    # Later inverted-exact lookup, not a tunnel and not the live host RPDB.
    ip -4 route add 192.0.2.99/32 via 198.51.100.1 dev hostpol src 198.51.100.2 table 1818
    ip -4 rule add priority 500 not fwmark 0xca6c/0xffffffff lookup 1818
    peer_ip -4 addr add 192.0.2.100/32 dev lo
    peer_ip -6 addr add 2001:db8:99::2/128 dev lo nodad
    ip -4 route add 192.0.2.100/32 via 198.51.100.1 dev hostpol src 198.51.100.2
    ip -6 route add 2001:db8:99::2/128 via 2001:db8:20::1 dev hostpol src 2001:db8:20::2
}
