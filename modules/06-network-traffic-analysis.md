# โมดูล 6 — Network Traffic Analysis

มองเครือข่ายผ่าน packet: ดูได้อะไร ใช้ Wireshark และ NetworkMiner อย่างไร

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 6.1 | [Network Traffic Basics](https://tryhackme.com/room/networktrafficbasics) | easy | ฟรี |
| 6.2 | [Wireshark: The Basics](https://tryhackme.com/room/wiresharkthebasics) | easy | พรีเมียม |
| 6.3 | [Wireshark: Packet Operations](https://tryhackme.com/room/wiresharkpacketoperations) | easy | พรีเมียม |
| 6.4 | [Wireshark: Traffic Analysis](https://tryhackme.com/room/wiresharktrafficanalysis) | medium | พรีเมียม |
| 6.5 | [NetworkMiner](https://tryhackme.com/room/networkminer) | easy | พรีเมียม |

---

## 6.1 Network Traffic Basics

### วิเคราะห์ traffic ไปทำไม
หาการบุกรุก, ติดตาม C2 และ exfiltration, แก้ปัญหาเครือข่าย, ยืนยันสิ่งที่ log บอกไม่หมด

### เห็นอะไรในแต่ละชั้น
| ชั้น | ข้อมูล | ตัวอย่างการโจมตีที่เห็น |
|---|---|---|
| Application | HTTP header/body, DNS query | ดาวน์โหลด payload, DNS tunneling |
| Transport | port, flags, sequence number | port scan, session hijack |
| Internet | IP, TTL, fragmentation | spoofing, fragmentation evasion |
| Link | MAC, ARP | ARP poisoning |

log ทั่วไปมักบอกแค่ header ถ้าจะเห็น payload ต้องมี full packet capture

### ทิศทาง
- **North–South** — เข้าออกองค์กร ผ่าน firewall
- **East–West** — ภายในด้วยกัน ใช้จับ lateral movement

### วิธีสังเกต
| วิธี | ได้อะไร | ข้อแลกเปลี่ยน |
|---|---|---|
| Log | สรุปเหตุการณ์ | เบา แต่รายละเอียดน้อย |
| Full packet capture (TAP, SPAN/mirror port) | ทุกอย่าง | พื้นที่เก็บมหาศาล |
| Flow (NetFlow, IPFIX) | ใครคุยกับใคร เท่าไร นานแค่ไหน | ไม่เห็นเนื้อหา |
| SNMP | สถานะและสถิติอุปกรณ์ | ไม่ใช่การดู traffic โดยตรง |

### เติมเต็มราย task

#### Task 4 · แหล่งกำเนิดและ flow

| แหล่ง | ตัวอย่าง | ลักษณะ traffic |
|---|---|---|
| Intermediary | firewall, switch, router, proxy | ปริมาณน้อย ใช้บริหาร เช่น routing, SNMP, syslog |
| Endpoint | server, workstation, IoT | ส่วนใหญ่ของ traffic |

ตัวอย่าง flow ที่ควรเข้าใจ
- **HTTPS ออกเว็บ:** เครื่อง → proxy/firewall → server (ถ้ามี TLS inspection จะแบ่งเป็นสอง session)
- **DNS ภายนอก:** เครื่อง → DNS ภายใน → DNS ภายนอก
- **SMB + Kerberos:** เครื่องขอ ticket จาก domain controller ก่อน แล้วจึงใช้ ticket เข้าถึง file share

---

## 6.2 Wireshark: The Basics

### หน้าจอ
1. **Packet List** — หนึ่งบรรทัดต่อ packet
2. **Packet Details** — แยกชั้น (Frame → Ethernet → IP → TCP → Application)
3. **Packet Bytes** — hex และ ASCII

### งานพื้นฐาน
| ต้องการ | ทำที่ |
|---|---|
| ข้อมูลไฟล์ capture และ hash | Statistics → Capture File Properties |
| รวมไฟล์ pcap | File → Merge |
| ไปยัง packet เลขที่ | Go → Go to Packet (`Ctrl+G`) |
| ค้นข้อความ/hex/regex | Edit → Find Packet (`Ctrl+F`) — เลือกพื้นที่ค้นให้ถูก |
| ทำเครื่องหมาย | `Ctrl+M` |
| ใส่คอมเมนต์ | คลิกขวา → Packet Comment |
| ดึงไฟล์จาก traffic | File → Export Objects → HTTP/SMB/… |
| รูปแบบเวลา | View → Time Display Format (ใช้ UTC ในรายงาน) |
| สรุปสิ่งผิดปกติ | Analyze → Expert Information |

### กรองแบบคลิก
คลิกขวาที่ฟิลด์ → **Apply as Filter**, **Prepare as Filter**, **Apply as Column**, **Conversation Filter**, **Follow → TCP/HTTP Stream**

### เติมเต็มราย task

#### Task 2 · ส่วนประกอบหน้าจอ สี และการดักสด

- ใช้ทำ: แก้ปัญหาเครือข่าย, หาความผิดปกติด้านความปลอดภัย, เรียนโปรโตคอล (ไม่ใช่ IDS และไม่แก้ packet)
- หน้าจอ: toolbar, display filter bar, recent files, capture filter/interfaces, status bar
- **สี:** View → Coloring Rules (ถาวร) หรือ Colorize Conversation (ชั่วคราว)
- **ดักสด:** ปุ่มครีบฉลามเริ่ม ปุ่มสี่เหลี่ยมหยุด

#### Task 4 · export และระดับของ Expert Info

- File → Export Specified Packets เพื่อแยกเฉพาะ packet ที่สนใจ
| ระดับ | สี | ความหมาย |
|---|---|---|
| Chat | น้ำเงิน | ลำดับการทำงานปกติ |
| Note | ฟ้า | เหตุการณ์ที่ควรรู้ |
| Warn | เหลือง | ผิดปกติ เช่น รหัส error ของแอป |
| Error | แดง | ปัญหา เช่น packet ผิดรูป |

---

## 6.3 Wireshark: Packet Operations

### เริ่มจากภาพรวมที่เมนู Statistics
| เมนู | ใช้ดู |
|---|---|
| Resolved Addresses | IP กับชื่อที่พบ |
| Protocol Hierarchy | มีโปรโตคอลอะไร สัดส่วนเท่าไร |
| Conversations | คู่ที่คุยกันและปริมาณ |
| Endpoints | รายการเครื่อง (เปิด name resolution / GeoIP ได้) |
| IPv4 Statistics, DNS, HTTP | สถิติเฉพาะโปรโตคอล |

### Capture filter กับ Display filter
| Capture (BPF) | Display |
|---|---|
| กรองตอนเก็บ ของที่ไม่เก็บหายถาวร | กรองตอนดู |
| `host 10.0.0.5 and tcp port 80` | `ip.addr == 10.0.0.5 && tcp.port == 80` |

### ตัวกรองที่ใช้บ่อย
```
ip.src == 10.0.0.5
ip.addr == 10.10.0.0/16
tcp.port in {80 443 8080}
udp.port == 53
http.request.method == "POST"
http.response.code == 200
dns.flags.response == 0
ip.ttl < 10
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

### ขั้นสูง
```
http.server contains "Apache"            # ตรงตัวพิมพ์
http.request.uri matches "\.(php|html)"  # regex
upper(http.server) contains "APACHE"     # แปลงตัวพิมพ์ก่อนเทียบ
string(ip.ttl) matches "[02468]$"        # แปลงตัวเลขเป็นข้อความ
```
บันทึกตัวกรองเป็น bookmark หรือปุ่ม และแยก **Profile** ตามงาน

### เติมเต็มราย task

#### Task 4 · ไวยากรณ์ capture filter และ display filter

Capture filter (BPF) ประกอบด้วย
| ส่วน | ค่า |
|---|---|
| Scope | `host`, `net`, `port`, `portrange` |
| Direction | `src`, `dst` |
| Protocol | `ether`, `ip`, `arp`, `tcp`, `udp` |

```
tcp port 80
src host 10.0.0.5 and not port 22
```
ตัวเปรียบเทียบใน display filter: `eq ==`, `ne !=`, `gt >`, `lt <`, `ge >=`, `le <=`
ตรรกะ: `and &&`, `or ||`, `not !`

สีของแถบกรอง: เขียว = ใช้ได้, แดง = ผิดไวยากรณ์, เหลือง = ใช้ได้แต่ผลอาจไม่ตรงที่คิด

#### Task 5 · ตัวกรองแยกโปรโตคอลเพิ่มเติม

```
ip.dst == 10.0.0.5
tcp.srcport == 4444
udp.dstport == 53
http.request.method == "GET"
dns.flags.response == 1
dns.qry.type == 1            # A record
```
ไม่รู้ชื่อฟิลด์ ให้ใช้ Analyze → Display Filter Expression

---

## 6.4 Wireshark: Traffic Analysis

### Nmap scan
| ชนิด | ลักษณะ | ตัวกรอง |
|---|---|---|
| TCP Connect (`-sT`) | handshake ครบ window มักใหญ่ | `tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.window_size > 1024` |
| SYN (`-sS`) | ไม่จบ handshake window มักเล็ก | `tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.window_size <= 1024` |
| UDP (`-sU`) | port ปิดตอบ ICMP unreachable | `icmp.type==3 && icmp.code==3` |

### ARP poisoning / MITM
```
arp.opcode == 1          # request
arp.opcode == 2          # reply
arp.duplicate-address-detected
```
สัญญาณ: IP เดียวมีสอง MAC, ARP reply จำนวนมากโดยไม่มีคนถาม, traffic ของเหยื่อวิ่งไปยัง MAC ของผู้โจมตี

### ระบุเครื่องและผู้ใช้
| โปรโตคอล | ตัวกรอง | ได้อะไร |
|---|---|---|
| DHCP | `dhcp.option.dhcp == 3` (Request), `== 5` (ACK) | `dhcp.option.hostname`, IP ที่ขอ, MAC |
| NetBIOS | `nbns` | ชื่อเครื่อง |
| Kerberos | `kerberos.CNameString` | ชื่อผู้ใช้ (ลงท้าย `$` คือชื่อเครื่อง) |

### Tunneling
```
icmp && data.len > 64
dns.qry.name.len > 50 && !mdns
dns contains "dnscat"
```
สัญญาณ DNS tunneling: subdomain ยาวและสุ่ม, query จำนวนมากไป domain เดียว

### FTP (ไม่เข้ารหัส)
```
ftp.request.command == "USER" || ftp.request.command == "PASS"
ftp.response.code == 230     # login สำเร็จ
ftp.response.code == 530     # login ไม่สำเร็จ
```

### HTTP
```
http.user_agent matches "(sqlmap|nmap|nikto)"
http.request.method == "POST" && (frame contains "jndi:")    # ร่องรอย Log4Shell
```
ดู User-Agent ที่สะกดผิดเล็กน้อย, มีหลายค่าจากเครื่องเดียว หรือมี payload

### HTTPS
- `tls.handshake.type == 1` Client Hello (ดู SNI ได้), `== 2` Server Hello
- ถอดรหัสได้ถ้ามีไฟล์ key log (`SSLKEYLOGFILE`): Preferences → Protocols → TLS → (Pre)-Master-Secret log filename

### ตัวช่วยท้าย
- **Tools → Credentials** รวมรหัสผ่านแบบ cleartext ที่พบ
- **Tools → Firewall ACL Rules** สร้างกฎบล็อกจาก packet ที่เลือก

### เติมเต็มราย task

#### Task 2 · port เปิดกับปิดตอบต่างกัน

| scan | port เปิด | port ปิด |
|---|---|---|
| Connect | SYN → SYN,ACK → ACK (แล้วตามด้วย RST หรือ FIN) | SYN → RST,ACK |
| SYN | SYN → SYN,ACK → RST | SYN → RST,ACK |
| UDP | เงียบ หรือมีคำตอบจากบริการ | ICMP type 3 code 3 |

กรอง flag: `tcp.flags == 2` (SYN), `== 18` (SYN,ACK), `== 4` (RST), `== 20` (RST,ACK)

#### Task 4 · DHCP option ที่ใช้ระบุเครื่อง

| option | ข้อมูล |
|---|---|
| 12 | hostname |
| 15 | domain name |
| 50 | IP ที่ขอ |
| 51 | อายุการเช่า |
| 56 | ข้อความเหตุผล (เช่น ใน NAK) |
| 61 | MAC ของ client |

ประเภทข้อความ `dhcp.option.dhcp`: 3 Request, 5 ACK, 6 NAK

#### Task 6 · กลุ่มรหัสตอบของ FTP

| ชุด | ความหมาย | ตัวอย่าง |
|---|---|---|
| x1x | ข้อมูล | 211 สถานะระบบ, 213 สถานะไฟล์ |
| x2x | การเชื่อมต่อ | 220 พร้อมให้บริการ, 227 เข้าโหมด passive, 228 long passive, 229 extended passive |
| x3x | การยืนยันตัว | 230 login สำเร็จ, 231 logout, 331 ต้องการรหัสผ่าน, 430 ชื่อหรือรหัสผิด |

530 = ยังไม่ login สำเร็จ หลายครั้งติดกันหลายบัญชีคือการเดารหัส

#### Task 7 · รหัส HTTP และการตรวจ Log4j

| รหัส | ความหมาย | รหัส | ความหมาย |
|---|---|---|---|
| 200 | สำเร็จ | 403 | ห้ามเข้าถึง |
| 301 / 302 | ย้ายถาวร / ชั่วคราว | 404 | ไม่พบ |
| 400 | คำขอผิด | 405 | method ไม่อนุญาต |
| 401 | ต้องยืนยันตัว | 408 / 500 / 503 | หมดเวลา / server พัง / ไม่พร้อม |

Log4j: มองหา POST ที่มีสตริง JNDI หรือค่า encode ใน header
```
(ip contains "jndi") or (ip contains "Exploit")
(frame contains "jndi") or (frame contains "Exploit")
```

---

## 6.5 NetworkMiner

เครื่องมือ forensics แบบ passive (NFAT) เด่นที่ **สรุปให้เร็ว** ว่าใน pcap มีเครื่องอะไร ไฟล์อะไร รหัสอะไร

| Tab | ดูอะไร |
|---|---|
| Hosts | IP, MAC, hostname, เดา OS, port ที่เปิด |
| Sessions | การเชื่อมต่อ |
| DNS | คำถาม-คำตอบ |
| Credentials | รหัสผ่าน, hash |
| Files / Images | ไฟล์ที่ประกอบคืนได้ |
| Messages | อีเมล/แชต |
| Parameters / Keywords | พารามิเตอร์และคำค้น |
| Anomalies | ความผิดปกติ |

มีโหมดดักสด (บน Windows) และโหมดอ่าน PCAP แต่จุดแข็งคือโหมดอ่าน PCAP เวอร์ชันต่างกันมีฟีเจอร์ต่างกัน

**ใช้คู่กัน:** NetworkMiner หาเป้า → Wireshark เจาะลึก

### เติมเต็มราย task

#### Task 2 · NetworkMiner ในงาน forensics

ข้อมูลเครือข่ายสำหรับสอบสวนมาได้สามแบบ: **traffic สด**, **ไฟล์ capture**, **log**
NetworkMiner เน้นสองแบบแรก ใช้ตอบว่า ใครอยู่ในเครือข่าย ส่งไฟล์อะไร และมี credential อะไรหลุด

#### Task 3 · โหมดการทำงาน ข้อดีข้อเสีย และเทียบกับ Wireshark

- โหมด: **Sniffer** (ดักสด เฉพาะ Windows ไม่แนะนำให้ใช้เป็น sniffer หลัก) และ **Packet parsing** (อ่าน PCAP)
- ข้อดี: ทำ OS fingerprinting, ดึงไฟล์, เก็บ credential, ค้นคำ cleartext ได้เร็ว เห็นภาพรวมทันที
- ข้อเสีย: ดักสดได้จำกัด, ไม่เหมาะกับ pcap ใหญ่, กรองและเจาะ packet ได้น้อย

| | NetworkMiner | Wireshark |
|---|---|---|
| จุดประสงค์ | ภาพรวมและ artifact | วิเคราะห์ลึก |
| กรอง | จำกัด | ละเอียด |
| ดึงไฟล์/รหัส | ง่ายมาก | ทำได้ หลายขั้นกว่า |
| OS fingerprinting | มี | ไม่มีในตัว |

#### Task 4 · เมนูและแผง Case

- **File** เปิด/รับ pcap · **Tools** ล้างข้อมูลที่โหลด · **Help** ตรวจรุ่น
- **Case Panel** แสดงไฟล์ที่เปิด คลิกขวาดู metadata หรือเอาออกได้

#### Task 6 · ความต่างระหว่างรุ่น

| เรื่อง | รุ่นเก่า (1.x) | รุ่นใหม่ (2.x) |
|---|---|---|
| MAC address | ข้อมูลพื้นฐาน | จับกรณี MAC/IP ขัดกันได้ |
| Frames | มีมุมมองราย frame | ตัดออกหรือย่อลง |
| Parameters | แยกได้น้อย | แยกได้ละเอียดกว่า |

ตรวจรุ่นที่ใช้ และเปิดทั้งสองรุ่นได้ถ้าต้องการข้อมูลที่รุ่นหนึ่งไม่แสดง

---

## ทบทวน

1. SYN scan ต่างจาก Connect scan อย่างไร
2. ต้องการรู้ว่าใครส่งข้อมูลออกมากสุด ดูเมนูไหน
3. subdomain ยาว 60 ตัวอักษร ส่งถี่ ๆ ไป domain เดียว น่าจะเป็นอะไร

<details><summary>เฉลย</summary>

1. SYN scan ไม่จบ three-way handshake
2. Statistics → Conversations หรือ Endpoints
3. DNS tunneling

</details>
