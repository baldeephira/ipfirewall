# ipfirewall
Program to update ip firewall ruleset based on analysis of webserver access logs.

## Description
ipfirewall is native binary program that scans given directoray path, reads access logs in that directory. If process-zip-logs command line argument is true,it processes timestamped .gz log files as well.  It reads logs, parses IP addresses, compares them against urls in ip-blockurls.txt file and constructs a list of unique ip addresses. These ip addresses are saved in ip-blocklist.txt. It then updates nft table named 'firewall' to update the sets allowlist_v4, allowlist_v6, blocklist_v4, blocklist_v6.  These sets should be configured to allow and block incoming tcp connections from IP/CIDR defined in these sets.

## Build instructions
```
cd firewall
env GOOS=linux GOARCH=arm64 go build
ls -ltr
```

## Install nftables
```
sudo dnf install nftables                       # install nftables, if needed
sudo nft list ruleset                           # list existing ruleset
sudo nft flush ruleset                          # flush/remove existing ruleset
sudo nft -c -f /etc/sysconfig/nftables.conf     # test file syntax without applying
sudo nft -f /etc/sysconfig/nftables.conf        # apply ruleset
```

## Configure nftables system service
```
sudo systemctl status nftables
sudo systemctl enable nftables
sudo systemctl start nftables
sudo systemctl cat nftables
```

## Deploy ipfirewall
```
cd /var/log/nginx
sudo cp ~/ipfirewall .
sudo vi ip-allowlist.txt
sudo vi ip-blocklist.txt
sudo vi ip-blockurls.txt
sudo chmod 700 ipfirewall
sudo chmod 600 ip-allowlist.txt ip-blocklist.txt ip-blockurls.txt
sudo ./ipfirewall help
sudo ./ipfirewall /var/log/nginx true
sudo nft list ruleset
```

## Configure ipfirewall system service
```
cd /etc/systemd/system
sudo vi ipfirewall.service
sudo vi ipfirewall.timer
sudo systemctl daemon-reload
sudo systemctl enable ipfirewall.timer
sudo systemctl start ipfirewall.timer
sudo systemctl status ipfirewall.timer
systemctl list-timers
journalctl -e -u ipfirewall.timer               # journal entries for timer
journalctl -e -u ipfirewall.service             # journal entries for service
sudo journalctl -e -k | grep "nft-blocklist"    # journal entries for nft-blocklist ips
```
