iptables -t nat -F
iptables -F
iptables -t nat -A POSTROUTING --source 192.1.3.0/24 --destination 0.0.0.0/0 -j SNAT --to-source 192.1.2.254
iptables -N LOGDROP
iptables -A LOGDROP -j LOG
iptables -A LOGDROP -j DROP
iptables -I FORWARD 1 --proto 50 -j LOGDROP
iptables -I FORWARD 2 --destination 192.0.2.0/24 -j LOGDROP
iptables -I FORWARD 3 --source 192.0.2.0/24 -j LOGDROP
iptables -I INPUT 1 --destination 192.0.2.0/24 -j LOGDROP
sysctl -w net.netfilter.nf_conntrack_udp_timeout=10
sysctl -w net.netfilter.nf_conntrack_udp_timeout_stream=10
echo "initdone"
: ==== end ====
