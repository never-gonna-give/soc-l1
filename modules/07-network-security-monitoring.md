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

### เติมเต็มราย task

#### Task 3 · องค์ประกอบของเครือข่ายองค์กรเล็ก

| องค์ประกอบ | หน้าที่ / ทำไมผู้โจมตีสนใจ |
|---|---|
| Workstation | จุดที่ผู้ใช้กดลิงก์ |
| File / Database server | ที่เก็บข้อมูลสำคัญ |
| Application server (web, mail, VPN) | เปิดออกภายนอก |
| AD / Authentication server | คุมทุกบัญชี ยึดได้คือจบ |
| Router / Switch | ทางเดินของ traffic |
| Firewall / อุปกรณ์ขอบ | ประตูและแหล่ง log |

#### Task 4 · log ฝั่งเครื่องและฝั่งเครือข่าย

การมองเห็นช่วย ตรวจความผิดปกติ, สอบสวน, ล่าภัย และทำตามข้อกำหนด

| | Host-centric | Network-centric |
|---|---|---|
| แหล่ง | OS log, application log, เครื่องมือ security | firewall, IDS/IPS, router/switch, proxy, VPN |
| บอกอะไร | process, ผู้ใช้, ไฟล์ | ใครต่อกับใคร ปริมาณเท่าไร |
| เด่นที่ | forensics ละเอียด, ประเมินผล malware | เห็นการบุกและการส่งข้อมูลออก |

#### Task 5 · หน้าที่ analyst ต่อ perimeter

เฝ้า log ขอบ, แยก noise จากการโจมตีจริง, เสนอกฎบล็อก, และสังเกตบริการที่ถูกเปิดออกภายนอกโดยไม่ตั้งใจ

#### Task 6 · สามสถานการณ์ที่ขอบเครือข่าย

| สถานการณ์ | log ที่ดู | สัญญาณ |
|---|---|---|
| สแกน port | firewall | IP เดียว DENY หลาย port ในเวลาสั้น |
| SQL injection | WAF | request มี `' OR 1=1` หรือ `UNION SELECT` ถูกบล็อกหรือปล่อยผ่าน |
| เดารหัส VPN | VPN gateway | ล้มเหลวซ้ำหลายครั้ง แล้วสำเร็จ |

```
WAF  src=198.51.100.9 uri="/login?id=1' OR '1'='1" rule=SQLi action=BLOCK
VPN  src=198.51.100.9 user=admin result=FAIL reason=bad_password
```

#### Task 7 · สอบสวนด้วยมือและด้วย Splunk

ลำดับเหตุการณ์ที่ควรมองหา: Recon → VPN brute force → Lateral movement → C2 beaconing → Data exfiltration

ด้วยมือ
```bash
grep "DENY" firewall.log | grep -oE "src=[0-9.]+" | sort | uniq -c | sort -nr | head
grep -i "fail" vpn.log | grep -oE "user=[^ ]+" | sort | uniq -c | sort -nr
grep "<IP ผู้ต้องสงสัย>" firewall.log ids.log vpn.log
```
ด้วย Splunk
```spl
index=<index> "<IP ผู้ต้องสงสัย>"
| stats count min(_time) max(_time) by sourcetype, action, dest_ip, dest_port
```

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

### เติมเต็มราย task

#### Task 2 · มุมผู้โจมตี มุมผู้ป้องกัน และความยาก

- ผู้โจมตีต้องการรู้ว่าจะโจมตีอะไร ด้วยช่องทางไหน
- ผู้ป้องกันใช้ discovery เช่นกันเพื่อทำ inventory และหาช่องโหว่
- ความยาก: scanner ที่ได้รับอนุญาตและระบบ monitoring ทำ traffic หน้าตาเดียวกัน, มีการสแกนจากอินเทอร์เน็ตตลอด, ผู้โจมตีสแกนช้า ๆ ให้ต่ำกว่าเกณฑ์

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

### เติมเต็มราย task

#### Task 3 · แรงจูงใจ ขั้นตอน และตัวบ่งชี้

**แรงจูงใจ:** เงิน, จารกรรม, รีดไถร่วมกับ ransomware, ก่อกวนทำลาย, ใช้ต่อในการเจาะครั้งหน้า

**กลุ่มที่เป็นข่าว:** APT29, FIN7, APT10, DarkSide — ดูเทคนิคของแต่ละกลุ่มที่ ATT&CK

**ลำดับ:** Discovery/Collection → Staging/บีบอัด → ส่งออก

| ตัวบ่งชี้ฝั่งเครื่อง | ตัวบ่งชี้ฝั่งเครือข่าย |
|---|---|
| ไฟล์ archive ใหม่ขนาดใหญ่ | ปริมาณขาออกพุ่ง |
| process อ่านไฟล์จำนวนมาก | ปลายทางใหม่ |
| มีเครื่องมือ sync/transfer แปลก | session ยาวผิดปกติ หรือโปรโตคอลผิด port |

#### Task 4 · ค้น DNS tunneling ใน Splunk

```spl
index=dns
| eval len=len(query)
| where len > 50
| stats count dc(query) as unique by src_ip
| sort - count
```

#### Task 5 · สัญญาณ FTP exfiltration

- ใช้บัญชีที่ถูกขโมย หรือ server FTP ของผู้โจมตีเอง
- FTP บน port ที่ไม่ใช่ 21
- แยกดู control (คำสั่ง) กับ data (ไฟล์)
```
ftp.request.command == "USER" || ftp.request.command == "PASS"
ftp.request.command == "STOR"
ftp-data && frame.len > 1000
```

#### Task 6 · รูปแบบ exfiltration ผ่าน HTTP/HTTPS

| รูปแบบ | สังเกต |
|---|---|
| POST อัปโหลดไป server ภายนอก | ขาออกมากกว่าขาเข้ามาก |
| GET ที่ฝังข้อมูล encode | URL/query ยาวผิดปกติ ถี่ |
| ผ่าน cloud storage หรือ CDN | ปลายทางดูปกติ ต้องดูปริมาณและผู้ใช้ |
| ซ่อนใน custom header | header ยาวแปลก |
| chunked / multipart | แบ่งเป็นชิ้นเพื่อหลบเกณฑ์ |
| ใน TLS | เห็นแค่ SNI, ปริมาณ, จังหวะ |

```spl
index=proxy method=POST
| stats count sum(bytes_out) as out by src_ip, domain
| sort - out
```

#### Task 7 · ตรวจ ICMP ที่มีข้อมูลแฝง

```
icmp                              # ดูทั้งหมดก่อน
icmp.type == 8                    # เฉพาะ echo request
icmp.type == 8 && frame.len > 100
```
ping ปกติมี payload เล็กและรูปแบบคงที่ ส่วน tunneling ใหญ่ เปลี่ยนเนื้อหา และถี่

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

### เติมเต็มราย task

#### Task 3 · ภาพรวม MITM

- ทำงานสองจังหวะ: **ดักกลาง (interception)** แล้ว **อ่านหรือแก้ (manipulation/decryption)**
- ชนิด: ARP spoofing, DNS spoofing, SSL stripping, rogue Wi-Fi, session hijacking
- ใน Cyber Kill Chain ใช้ได้หลายจุด เช่น เป็นช่องทาง exploitation หรือใช้แทรก malware ระหว่างดาวน์โหลด (installation)
- ตัวอย่างจริง: การดักผ่าน Wi-Fi ปลอมในที่สาธารณะ, เหตุ DigiNotar (2011) ที่มีการออกใบรับรองปลอม

#### Task 4 · กรอง ARP หา spoofing

ARP ไม่มีการยืนยันตัวตน ใครตอบก็เชื่อ
```
arp
arp.opcode == 1                                     # request
arp.opcode == 2                                     # reply
arp.isgratuitous                                    # ประกาศโดยไม่มีคนถาม
arp.opcode == 2 && arp.src.proto_ipv4 == <gateway>  # ใครอ้างว่าเป็น gateway
eth.src == <MAC ต้องสงสัย>
```
สัญญาณ: IP เดียวมีหลาย MAC, reply ไม่มีคนขอ, ปริมาณ ARP สูง, probe/reply วนซ้ำ, traffic ไป gateway เปลี่ยนเส้นทาง

#### Task 5 · แยกคำตอบ DNS จริงกับปลอม

```
dns && dns.qry.name == "<domain ของเรา>"
dns.flags.response == 1 && ip.src == <DNS จริง>
dns.flags.response == 1 && ip.src != <DNS จริง>
```
ลำดับที่เห็น: เหยื่อถาม → คำตอบปลอมมาถึงก่อน → เหยื่อต่อไป IP ผู้โจมตี

#### Task 6 · ร่องรอย SSL stripping

- เทียบคำขอแรกกับคำตอบ: ควรถูก redirect ไป HTTPS แต่กลับได้หน้า HTTP
- ลิงก์ในหน้าเว็บถูกเขียนใหม่จาก `https` เป็น `http`
- เตือนเรื่องใบรับรอง
- ไม่มี TLS handshake (`tls.handshake`) กับ server ที่ปกติมี

timeline ที่ประกอบได้: ARP spoof เริ่ม → เหยื่อถาม DNS → คำตอบปลอม → เหยื่อต่อผ่าน HTTP → เห็น POST รหัสผ่านเป็นข้อความธรรมดา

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

### เติมเต็มราย task

#### Task 3 · โหมดของ Snort โดยย่อ

| โหมด | ใช้ทำ |
|---|---|
| Sniffer | อ่าน packet แสดงบนจอ |
| Packet logger | เก็บ traffic ลงไฟล์ |
| NIDS | ตรวจตามกฎและแจ้งเตือน |

#### Task 4 · สร้าง ทดสอบ และรันกฎกับ PCAP

```bash
sudo nano /etc/snort/rules/local.rules
sudo snort -q -l /var/log/snort -i lo -A console -c /etc/snort/snort.conf   # ฟังสด
ping 127.0.0.1                                                              # สร้าง traffic ทดสอบ
sudo snort -q -l /var/log/snort -r capture.pcap -A console -c /etc/snort/snort.conf
```
ส่วนของกฎ: action, protocol, source IP/port, destination IP/port และ metadata (`msg`, `sid`, `rev`)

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

### เติมเต็มราย task

#### Task 3 · ชนิดของ IDS/IPS และเทคนิคตรวจจับ

| ชนิด | ขอบเขต |
|---|---|
| NIDS / NIPS | ทั้ง subnet |
| HIDS / HIPS | เครื่องเดียว |
| NBA (Network Behaviour Analysis) | ดูพฤติกรรมทั้งเครือข่าย ต้องมีช่วงเรียนรู้ baseline |
| WIPS | เครือข่ายไร้สาย |

| เทคนิค | อาศัย |
|---|---|
| Signature-based | รูปแบบของภัยที่รู้จัก |
| Behaviour-based | ความเบี่ยงจาก baseline |
| Policy-based | การละเมิดนโยบายที่กำหนด |

#### Task 4 · ตรวจรุ่นและทดสอบ config

```bash
snort -V
sudo snort -c /etc/snort/snort.conf -T
```
`-q` ซ่อน banner

#### Task 5 · เลือก interface ตอน sniff

```bash
sudo snort -v -i eth0
sudo snort -d -e -i eth0
```

#### Task 6 · อ่าน log และเรื่องสิทธิ์ของไฟล์

```bash
sudo snort -dev -K ASCII -l .
sudo snort -r snort.log.<timestamp> -n 10
sudo snort -r snort.log.<timestamp> 'udp and port 53'   # กรองแบบ BPF
```
ไฟล์ที่ snort สร้างตอนรันด้วย sudo เป็นของ root ต้องยกระดับสิทธิ์หรือ `sudo chown` ก่อนอ่าน

#### Task 7 · ตัวเลือกของโหมด IDS/IPS

| flag | ผล |
|---|---|
| `-N` | ไม่เก็บ packet log |
| `-D` | รันเป็น background |
| `-A` | รูปแบบแจ้งเตือน |

ใช้ร่วมกับ flag โหมดอื่นได้ เช่น `-X` หรือ `-v`

#### Task 9 · ตัวอย่างการเขียน IP และ port ในกฎ

```
alert icmp 192.168.1.56 any -> any any (msg:"single IP"; sid:1000101; rev:1;)
alert icmp 192.168.1.0/24 any -> any any (msg:"range"; sid:1000102; rev:1;)
alert icmp [192.168.1.0/24,10.1.1.0/24] any -> any any (msg:"multiple"; sid:1000103; rev:1;)
alert icmp !192.168.1.0/24 any -> any any (msg:"exclude"; sid:1000104; rev:1;)
alert tcp any any -> any !22 (msg:"not ssh"; sid:1000105; rev:1;)
alert tcp any any -> any 1:1024 (msg:"range"; sid:1000106; rev:1;)
alert tcp any any -> any :1024 (msg:"up to 1024"; sid:1000107; rev:1;)
alert tcp any any -> any 1025: (msg:"from 1025"; sid:1000108; rev:1;)
```
Snort 2 รองรับโปรโตคอลในหัวกฎคือ `ip`, `tcp`, `udp`, `icmp` ส่วนบริการอย่าง FTP ระบุด้วย port

#### Task 10 · ตัวแปรใน snort.conf

| ตัวแปร | ความหมาย |
|---|---|
| `HOME_NET` | เครือข่ายที่ป้องกัน |
| `EXTERNAL_NET` | ภายนอก มักตั้งเป็น `any` หรือ `!$HOME_NET` |
| `RULE_PATH` | โฟลเดอร์กฎ |
| `SO_RULE_PATH` | กฎแบบ shared object |
| `PREPROC_RULE_PATH` | กฎของ preprocessor |

ต้อง include ไฟล์กฎใน config กฎจึงทำงาน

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
