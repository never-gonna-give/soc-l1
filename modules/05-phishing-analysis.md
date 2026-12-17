# โมดูล 5 — Phishing Analysis

แยกชิ้นส่วนอีเมล หาตัวบ่งชี้ วิเคราะห์อย่างปลอดภัย และป้องกัน

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 5.1 | [Phishing Analysis Fundamentals](https://tryhackme.com/room/phishingemails1tryoe) | easy | ฟรี |
| 5.2 | [Phishing Emails in Action](https://tryhackme.com/room/phishingemails2rytmuv) | easy | ฟรี |
| 5.3 | [Phishing Analysis Tools](https://tryhackme.com/room/phishingemails3tryoe) | easy | พรีเมียม |
| 5.4 | [Phishing Prevention](https://tryhackme.com/room/phishingemails4gkxh) | easy | พรีเมียม |
| 5.5 | [The Greenholt Phish](https://tryhackme.com/room/phishingemails5fgjlzxc) | easy | พรีเมียม |
| 5.6 | [Snapped Phish-ing Line](https://tryhackme.com/room/snappedphishingline) | easy | พรีเมียม |

ในโมดูลนี้มี **Phishing Unfolding** เพิ่มด้วย เป็นสถานการณ์จำลองให้คัดกรอง alert phishing สด ๆ ใน SOC Simulator

> ⚠️ ตัวอย่างอีเมลและไฟล์อันตราย ให้เปิดใน VM ของ lab เท่านั้น

---

## 5.1 Phishing Analysis Fundamentals

### ที่อยู่อีเมล
`user@domain` — ส่วนหน้าคือกล่องจดหมาย ส่วนหลังคือ domain ของผู้ให้บริการ

### การส่งอีเมล
| โปรโตคอล | หน้าที่ | Port (ปกติ / เข้ารหัส) |
|---|---|---|
| SMTP | ส่ง | 25, 587 / 465 |
| POP3 | ดาวน์โหลดมาเก็บที่เครื่อง | 110 / 995 |
| IMAP | อ่านแบบ sync กับ server | 143 / 993 |

`ผู้ส่ง → SMTP server ต้นทาง → ถาม DNS หา MX → SMTP server ปลายทาง → กล่องผู้รับ → POP3/IMAP`

### Email header
| Header | ดูอะไร |
|---|---|
| `From` | ชื่อที่แสดง (ปลอมง่าย) |
| `Return-Path` | ที่อยู่รับอีเมลตีกลับ |
| `Reply-To` | ถ้าต่างจาก From ให้สงสัย |
| `Received` | เส้นทาง — **อ่านจากล่างขึ้นบน** |
| `X-Originating-IP` | IP ต้นทาง (มีบางระบบ) |
| `Authentication-Results` | ผล SPF / DKIM / DMARC |
| `Message-ID` | domain ควรสอดคล้องกับผู้ส่ง |

### Email body
เป็นข้อความธรรมดาหรือ HTML ไฟล์แนบถูกเข้ารหัส Base64 โดยมี header กำกับ
```
Content-Type: application/pdf; name="invoice.pdf"
Content-Disposition: attachment
Content-Transfer-Encoding: base64
```

### ประเภท
Spam, MalSpam (มี malware), Phishing, Spear Phishing, Whaling, Smishing, Vishing, BEC

### Defang ก่อนบันทึก
`http://bad.com` → `hxxp://bad[.]com` กันการกดโดยไม่ตั้งใจ

### เติมเต็มราย task

#### Task 4 · วิธีเปิดดู header ดิบ

ใช้คำสั่งแสดงต้นฉบับในโปรแกรมอีเมล (เช่น View Message Source, Show original) หรือเปิดไฟล์ `.eml` ด้วย text editor

#### Task 5 · ดู HTML source และประกอบไฟล์แนบคืน

- เปิดต้นฉบับ HTML เพื่อดูปลายทางจริงใน `href` และรูปที่โหลดจากภายนอก
- ไฟล์แนบ: หาส่วนที่มี `Content-Transfer-Encoding: base64` คัดลอกเฉพาะก้อนข้อมูลลงไฟล์แล้วถอดใน VM
```bash
base64 -d attachment.b64 > attachment.bin
file attachment.bin
sha256sum attachment.bin
```

---

## 5.2 Phishing Emails in Action

ฝึกอ่านอีเมลล่อลวงหลายแนว (ยกเลิกคำสั่งซื้อ, ติดตามพัสดุ, ดาวน์โหลดเอกสาร, บัญชีถูกระงับ, ใบเสร็จ, แจ้งจัดส่ง)

### ตัวบ่งชี้
| สัญญาณ | ตัวอย่าง |
|---|---|
| ผู้ส่งไม่ตรงแบรนด์ | แสดงชื่อร้านค้า แต่ address เป็น domain ไม่เกี่ยวข้อง |
| เร่งรัด/ข่มขู่ | "บัญชีจะถูกปิดใน 24 ชั่วโมง" |
| ทักทายกว้าง ๆ | "Dear Customer" |
| ลิงก์ไม่ตรงข้อความ | ปุ่มเขียนชื่อธนาคาร แต่ href ไปที่อื่น |
| URL shortener | ซ่อนปลายทาง |
| Typosquatting | `paypa1`, `rnicrosoft` |
| Tracking pixel | รูป 1x1 บอกผู้ส่งว่าเปิดแล้ว |
| BCC ผู้รับ | หว่านโดยซ่อนรายชื่อ |
| ไฟล์แนบเสี่ยง | `.html`, `.iso`, `.zip`, `.xlsm`, `.docm`, `.pdf` ที่มีแต่ปุ่มลิงก์, ไฟล์นามสกุลซ้อน `.pdf.exe` |

### เทคนิคที่เจอในตัวอย่างแนวนี้
- หน้า login ปลอมที่ขึ้น "รหัสผิด" เพื่อให้กรอกซ้ำและเก็บรหัส
- เอกสารปลอมที่พาไปหน้า "ล็อกอินด้วยอีเมลเพื่อดู"
- ไฟล์ Excel ที่ให้กด Enable Content เพื่อรัน macro

### เติมเต็มราย task

#### Task 7 · เมื่อไฟล์แนบรันโปรแกรมได้

อีเมลแจ้งจัดส่งพร้อมไฟล์แนบที่ทำให้มี executable ทำงาน อาจนำไปสู่
1. ฝังตัว (persistence)
2. ส่งข้อมูลออก
3. ติดตั้ง ransomware

SOC จึงต้องตรวจต่อที่เครื่อง ไม่จบที่การลบอีเมล: process หลังเปิดไฟล์, ไฟล์ใหม่, การเชื่อมต่อ, persistence

---

## 5.3 Phishing Analysis Tools

### เก็บ artifact อะไร
- **จาก header:** ผู้ส่ง, ผู้รับ, หัวเรื่อง, วันเวลา, sending IP, reverse DNS ของ IP, Reply-To
- **จาก body:** URL ทั้งหมด, ชื่อไฟล์แนบ, SHA-256 ของไฟล์แนบ

### เครื่องมือ
| งาน | เครื่องมือ |
|---|---|
| อ่าน header | Message Header Analyzer, Google Admin Toolbox Messageheader, mailheader.org |
| ข้อมูล IP | ipinfo.io, AbuseIPDB, Talos Intelligence |
| ตรวจ URL | urlscan.io, VirusTotal, PhishTank |
| ถอดรหัส/แยกข้อมูล | CyberChef (From Base64, Extract URLs, Defang) |
| Sandbox | ANY.RUN, Hybrid Analysis, Joe Sandbox |
| รวมทุกอย่าง | PhishTool |

### คำสั่งคำนวณ hash
```bash
sha256sum invoice.pdf
```
```powershell
Get-FileHash .\invoice.pdf -Algorithm SHA256
```

> ค้นด้วย **hash** ก่อนอัปโหลดไฟล์ เพราะไฟล์ที่อัปโหลดขึ้นบริการสาธารณะอาจมีข้อมูลองค์กรและคนอื่นดาวน์โหลดได้

### ลำดับวิเคราะห์
1. บันทึกเป็น `.eml` แล้วเปิดด้วย text editor
2. อ่าน header และผล authentication
3. ดึง URL และไฟล์แนบ (ไม่คลิก)
4. ตรวจ reputation และ sandbox
5. ตัดสิน แล้วหาว่ามีใครได้รับ/คลิก/เปิดบ้าง

### เติมเต็มราย task

#### Task 4 · วิเคราะห์ body

- คลิกขวาคัดลอกลิงก์ (ไม่กดเปิด) หรือให้เครื่องมือดึง URL ทั้งหมดจากต้นฉบับ เช่น CyberChef → Extract URLs
- จด domain หลักของแต่ละ URL แยกจาก subdomain
- ไฟล์แนบ: บันทึกใน VM แล้วหา SHA-256 ก่อนค้น reputation

#### Task 6 · ขั้นตอนใช้ PhishTool

1. อัปโหลดอีเมล `.eml` (อย่าอัปโหลดอีเมลจริงขององค์กรโดยไม่ได้รับอนุญาต)
2. ดู header, ผล SPF/DKIM/DMARC, ลำดับ Received, URL และไฟล์แนบที่แยกให้
3. ตรวจ artifact ต่อกับ threat intel (บางอย่างต้องตั้ง API key)
4. ปิดเคส: เลือกผลตัดสิน, ติดป้าย artifact ที่เป็นอันตราย, จดเหตุผล

#### Task 9 · อ่านรายงาน sandbox ของไฟล์ Excel

- process tree: `EXCEL.EXE` สร้างอะไร
- การเชื่อมต่อและ DNS ที่เกิดหลังเปิดไฟล์
- ไฟล์ที่ถูกวางลงเครื่อง
- ป้ายช่องโหว่หรือเทคนิคที่ sandbox ติดให้ (เอกสาร Office อาจใช้ CVE แทน macro)

---

## 5.4 Phishing Prevention

### SPF — ใครส่งแทน domain นี้ได้
```
v=spf1 ip4:203.0.113.0/24 include:_spf.google.com -all
```
`-all` ปฏิเสธที่เหลือ, `~all` softfail, `?all` เป็นกลาง

### DKIM — ลายเซ็นดิจิทัลของข้อความ
server ผู้ส่งเซ็นด้วย private key ผู้รับตรวจด้วย public key ใน DNS
```
selector._domainkey.example.com  TXT  "v=DKIM1; k=rsa; p=<public key>"
```

### DMARC — ถ้าตรวจไม่ผ่านให้ทำอะไร
```
_dmarc.example.com  TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"
```
- `p=none` (แค่รายงาน) → `quarantine` (เข้า spam) → `reject` (ปฏิเสธ)
- DMARC ผ่านเมื่อ SPF **หรือ** DKIM ผ่าน และ domain **ตรงกัน (alignment)** กับ `From`

### S/MIME
ใช้ใบรับรอง ให้ **ลายเซ็น** (ยืนยันตัวตน, ความครบถ้วน, ปฏิเสธไม่ได้) และ **การเข้ารหัส** (ความลับ)

### รหัสตอบกลับ SMTP
| รหัส | ความหมาย |
|---|---|
| 220 | พร้อมให้บริการ |
| 250 | สำเร็จ |
| 354 | เริ่มส่งเนื้อหาได้ |
| 421 | ไม่พร้อม ปิดการเชื่อมต่อ |
| 450 / 451 / 452 | ล้มเหลวชั่วคราว |
| 550 / 553 / 554 | ปฏิเสธ (ไม่มีกล่อง / ชื่อไม่อนุญาต / ธุรกรรมล้มเหลว) |

ฝึกดูใน Wireshark: `smtp`, `smtp.response.code == 550`, `imf`

### ชั้นป้องกันขององค์กร
email gateway กรองผู้ส่ง/URL/ไฟล์แนบ, sandbox, เขียน URL ใหม่เพื่อตรวจตอนคลิก, ป้ายเตือนอีเมลภายนอก, MFA ที่ทน phishing (FIDO2), อบรมผู้ใช้ และปุ่มรายงาน

### เติมเต็มราย task

#### Task 2 · เครื่องมือตรวจ SPF

ใช้ SPF Surveyor ดูระเบียนและแตก `include` ให้เห็น ใช้ Google Admin Toolbox Messageheader อ่านผล SPF จาก header จริง

#### Task 4 · ตรวจระเบียน DMARC

ใช้ domain checker ออนไลน์ หรือถาม DNS ตรง
```bash
dig +short TXT _dmarc.example.com
dig +short TXT example.com          # SPF
```

#### Task 7 · ตรวจอีเมลและไฟล์แนบใน PCAP

- กรอง `imf` (Internet Message Format) เพื่อดูเนื้ออีเมลและ header
- คลิกขวา → Follow → TCP Stream เพื่ออ่านบทสนทนา SMTP ทั้งหมด
- File → Export Objects → IMF เพื่อดึงอีเมลออกมาเป็นไฟล์
- ไฟล์แนบอยู่ในรูป base64 ต้องถอดก่อนคำนวณ hash

---

## 5.5 The Greenholt Phish (แบบฝึกวิเคราะห์)

โจทย์คือสอบสวนอีเมลน่าสงสัยหนึ่งฉบับ ใช้ checklist นี้

- [ ] หัวเรื่อง วันเวลา ผู้ส่งที่แสดง
- [ ] Reply-To และ Return-Path
- [ ] IP ต้นทางจาก `Received` ล่างสุด และเจ้าของ IP (whois)
- [ ] ระเบียน SPF และ DMARC ของ domain (`nslookup -type=txt domain`)
- [ ] ชื่อไฟล์แนบ, SHA-256, ขนาด
- [ ] ชนิดไฟล์จริงจาก magic bytes (`file <ชื่อไฟล์>`) — นามสกุลอาจหลอก

---

## 5.6 Snapped Phish-ing Line (แบบฝึกวิเคราะห์)

หลายคนในองค์กรได้อีเมลล่อลวงชุดเดียวกัน ต้องตามไปถึง **phishing kit** ของผู้โจมตี

1. เปรียบเทียบอีเมลทุกฉบับ หาผู้ส่ง ผู้รับ และไฟล์แนบร่วมกัน
2. เปิดไฟล์แนบ HTML ด้วย text editor หา URL ที่ redirect ไป
3. ใน VM ของ lab: สำรวจ path ของเว็บ phishing ว่ามี directory listing หรือไฟล์ `.zip` ของ kit หรือไม่
4. แตกไฟล์ อ่านโค้ด PHP หาว่าส่งข้อมูลที่ขโมยไปที่ใด
5. หา log ที่ kit เก็บ เพื่อรู้ว่าใครตกเป็นเหยื่อ
6. ตรวจ hash ของ kit กับ threat intel

> ทำเฉพาะกับเป้าหมายใน lab เท่านั้น การเข้าไปสำรวจเว็บของคนอื่นนอกขอบเขตที่ได้รับอนุญาตผิดกฎหมาย

---

## ทบทวน

1. อ่าน `Received` จากทางไหน
2. `p=none` ใน DMARC หมายความว่าอย่างไร
3. ทำไมควรค้น hash ก่อนอัปโหลดไฟล์
4. SPF ผ่าน แปลว่าอีเมลปลอดภัยใช่ไหม

<details><summary>เฉลย</summary>

1. ล่างขึ้นบน
2. ยังไม่บังคับ แค่เก็บรายงาน
3. กันข้อมูลองค์กรรั่วสู่บริการสาธารณะ และไม่ให้ผู้โจมตีรู้ตัว
4. ไม่ใช่ — ผู้โจมตีตั้ง SPF ให้ domain ของตัวเองได้

</details>
