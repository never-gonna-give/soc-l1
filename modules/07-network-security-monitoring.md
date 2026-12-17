# โมดูล 7 — Network Security Monitoring

เฝ้าขอบเครือข่ายและจับการโจมตี: สแกน, ส่งข้อมูลออก, MITM และใช้ IDS

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 7.1 | [Network Security Essentials](https://tryhackme.com/room/networksecurityessentials) | easy | ฟรี |
| 7.2 | [Network Discovery Detection](https://tryhackme.com/room/networkdiscoverydetection) | medium | ฟรี |
| 7.3 | [Data Exfiltration Detection](https://tryhackme.com/room/dataexfildetection) | medium | พรีเมียม |
| 7.4 | [Man-in-the-Middle Detection](https://tryhackme.com/room/mitmdetection) | easy | พรีเมียม |
| 7.5 | [IDS Fundamentals](https://tryhackme.com/room/idsfundamentals) | easy | พรีเมียม |
| 7.6 | [Snort](https://tryhackme.com/room/snort) | medium | ฟรี |

---

## 7.1 Network Security Essentials

### การมองเห็น (visibility)
ป้องกันสิ่งที่มองไม่เห็นไม่ได้ ต้องรู้ว่ามีเครื่องอะไร subnet ไหน และ log มาจากจุดใดบ้าง

### Perimeter
ขอบระหว่างเครือข่ายภายในกับภายนอก

| อุปกรณ์ | หน้าที่ |
|---|---|
| Firewall | อนุญาต/ปฏิเสธตาม IP, port, โปรโตคอล, แอป |
| IDS / IPS | แจ้งเตือน / บล็อกการโจมตี |
| WAF | ป้องกันเว็บแอป |
| VPN gateway | ทางเข้าระยะไกล |
| Proxy | ควบคุมการออกเว็บ |
| DMZ | โซนของบริการที่เปิดสู่ภายนอก |

### อ่าน log ขอบเครือข่ายหาการบุกรุก
```
2026-03-01T02:11:04 action=DENY  src=198.51.100.23 dst=203.0.113.5 dport=22
2026-03-01T02:11:05 action=DENY  src=198.51.100.23 dst=203.0.113.5 dport=23
2026-03-01T02:11:09 action=ALLOW src=198.51.100.23 dst=203.0.113.5 dport=3389
```
ลำดับการสอบสวน: สแกน (DENY รัว) → พบ port ที่ ALLOW → ดู VPN/auth log ว่า brute force หรือ login ได้ไหม → ดูการเคลื่อนที่ภายใน → ดูข้อมูลขาออก

---

## 7.2 Network Discovery Detection

### Discovery คือ
ผู้โจมตีถามว่า มีเครื่องอะไรอยู่ เปิด port อะไร รันบริการรุ่นไหน

| แบบ | ความหมาย | ความรุนแรงโดยทั่วไป |
|---|---|---|
| External scan | จาก IP ภายนอก | เกิดตลอดเวลา มักต่ำ บล็อกได้ |
| Internal scan | จากเครื่องภายใน | **สูง** — อาจถูกยึดแล้ว |
| Horizontal | port เดียว หลายเครื่อง | หาเครื่องที่มีบริการเป้าหมาย |
| Vertical | หลาย port เครื่องเดียว | สำรวจเป้าหมายเฉพาะ |

### กลไกการสแกน
| วิธี | สิ่งที่เห็น |
|---|---|
| ARP scan | ARP request ถามทุก IP ใน subnet |
| Ping sweep | ICMP echo request จำนวนมาก |
| TCP SYN | SYN รัว, ได้ SYN-ACK แล้วตอบ RST |
| TCP Connect | handshake ครบแล้วปิดทันที |
| UDP | ได้ ICMP port unreachable กลับ |

### ตัวอย่างคำค้นจับ horizontal scan
```spl
index=firewall
| bin _time span=5m
| stats dc(dst_ip) as hosts by _time, src_ip, dst_port
| where hosts > 20
```
vertical scan ให้เปลี่ยนเป็น `dc(dst_port) ... by src_ip, dst_ip`

ก่อนสรุปว่าเป็นภัย ให้เช็กว่าเป็น vulnerability scanner ของทีมเองหรือไม่

---

## 7.3 Data Exfiltration Detection

### ตัวบ่งชี้ทั่วไป
ปริมาณข้อมูลขาออกผิดปกติ, ปลายทางใหม่ไม่เคยเห็น, เวลาแปลก, มีการบีบอัด/เข้ารหัสไฟล์จำนวนมากก่อนหน้า

| ช่องทาง | สัญญาณ | ตัวกรอง Wireshark |
|---|---|---|
| DNS tunneling | query ยาว สุ่ม ถี่, TXT record เยอะ, subdomain ไม่ซ้ำจำนวนมาก | `dns && dns.qry.name.len > 50` |
| FTP | `STOR` ไฟล์ใหญ่ไปภายนอก, บัญชี anonymous | `ftp.request.command == "STOR"` / `ftp-data` |
| HTTP | POST ขนาดใหญ่, อัปโหลดไป host แปลก | `http.request.method == "POST" && frame.len > 1000` |
| ICMP | payload ใหญ่ผิดปกติของ echo | `icmp.type == 8 && data.len > 64` |

### คำค้นหาผู้ส่งข้อมูลออกมาก
```spl
index=proxy
| stats sum(bytes_out) as out by src_ip, dest_host
| where out > 500000000
| sort - out
```

---

## 7.4 Man-in-the-Middle Detection

ผู้โจมตีแทรกกลางการสื่อสารเพื่อดักอ่านหรือแก้ไข

### ARP spoofing
ส่ง ARP reply ปลอมให้เหยื่อเชื่อว่า MAC ของผู้โจมตีคือ gateway
- จับ: IP gateway เปลี่ยน MAC, `arp.duplicate-address-detected`, gratuitous ARP ถี่
- ป้องกัน: Dynamic ARP Inspection, DHCP snooping, port security

### DNS spoofing
ตอบ DNS ปลอมให้ชี้ไป IP ผู้โจมตี
- จับ: มีคำตอบสองชุดต่อ query เดียว, ผู้ตอบไม่ใช่ DNS server ขององค์กร, IP ที่ได้ผิดจากปกติ
```
dns.flags.response == 1 && ip.src != <IP ของ DNS server จริง>
```
- ป้องกัน: DNSSEC, บังคับใช้ resolver ที่กำหนด

### SSL stripping
ลดระดับ HTTPS เป็น HTTP ระหว่างเหยื่อกับผู้โจมตี
- จับ: เว็บที่ควรเป็น HTTPS กลับมี request แบบ HTTP, มีข้อมูล login เป็น cleartext, redirect ผิดปกติ
- ป้องกัน: HSTS

---

## 7.5 IDS Fundamentals

### IDS กับ IPS
IDS **แจ้งเตือน** (ดูสำเนา traffic) ส่วน IPS **บล็อกได้** (วางขวางทาง)

| แบ่งตามตำแหน่ง | | แบ่งตามวิธีตรวจ | |
|---|---|---|---|
| NIDS | ดูทั้งเครือข่าย | Signature | แม่นกับภัยที่รู้จัก พลาด zero-day |
| HIDS | ดูเฉพาะเครื่อง | Anomaly | เจอของใหม่ได้ FP สูงกว่า |
| | | Hybrid | ผสมสองแบบ |

### Snort พื้นฐาน
ไฟล์ตั้งค่า `/etc/snort/snort.conf`, กฎของเราใส่ `/etc/snort/rules/local.rules`
```
alert icmp any any -> $HOME_NET any (msg:"Ping detected"; sid:1000001; rev:1;)
```

---

## 7.6 Snort

(ไวยากรณ์ด้านล่างเป็น Snort 2)

### โหมดการทำงาน
| โหมด | คำสั่ง |
|---|---|
| Sniffer | `snort -v` (header), `-d` (payload), `-e` (link layer), `-X` (ทั้งหมดแบบ hex) |
| Packet Logger | `snort -dev -l ./logs` , `-K ASCII`, อ่านกลับ `snort -r <file>` |
| IDS/IPS | `snort -c /etc/snort/snort.conf -A console` |
| PCAP | `snort -c snort.conf -q -r file.pcap -A full` |

- `-T` ทดสอบ config, `-q` เงียบ, `-n 10` หยุดเมื่อครบ 10 packet
- โหมดแจ้งเตือน `-A`: `console`, `fast`, `full`, `cmg`, `none`
- IPS inline: `-Q --daq afpacket -i eth0:eth1`
- หลาย pcap: `--pcap-list="a.pcap b.pcap" --pcap-show`

### โครงกฎ
```
action proto src_ip src_port direction dst_ip dst_port (options)
alert  tcp   any    any      ->        $HOME_NET 80   (msg:"..."; content:"GET"; nocase; sid:1000002; rev:1;)
```
- action: `alert`, `log`, `drop`, `reject`
- direction: `->` หรือ `<>` (ไม่มี `<-`)
- `!` ปฏิเสธ, `[80,443]` รายการ, `1:1024` ช่วง

| option | ใช้ |
|---|---|
| `msg` | ข้อความแจ้งเตือน |
| `sid` | รหัสกฎ (กฎตัวเอง ≥ 1000000) |
| `rev` | รุ่นของกฎ |
| `content` | ค้นข้อความ หรือ hex `\|FF D8\|` |
| `nocase`, `fast_pattern` | ไม่สนตัวพิมพ์ / ใช้เป็นตัวคัดกรองแรก |
| `flags` | TCP flags เช่น `S` |
| `dsize` | ขนาด payload |
| `id`, `sameip` | IP id / ต้นทางเท่ากับปลายทาง |
| `reference` | อ้างอิง CVE |

### โครงสร้างภายใน
Packet Decoder → Preprocessors → Detection Engine → Logging/Alerting → Outputs

### ควรจำ
- แก้กฎแล้วทดสอบด้วย `-T` ก่อนเสมอ
- กฎกว้างเกินไปทำให้ alert ท่วม
- สำรอง config ก่อนแก้

---

## ทบทวน

1. พบเครื่องภายในสแกน port 445 ของเครื่องอื่น 200 เครื่อง เป็น scan แบบไหน ควรทำอะไร
2. IDS ต่างจาก IPS อย่างไร
3. เขียนกฎ Snort แจ้งเตือนเมื่อมีการเชื่อมต่อ SSH เข้า `$HOME_NET`

<details><summary>เฉลย</summary>

1. Internal horizontal scan — ตรวจว่าเป็นเครื่องมือที่ได้รับอนุญาตไหม ถ้าไม่ให้ escalate และกักกันเครื่อง
2. IDS แจ้งเตือน IPS บล็อกได้
3. `alert tcp any any -> $HOME_NET 22 (msg:"SSH connection attempt"; flags:S; sid:1000010; rev:1;)`

</details>
