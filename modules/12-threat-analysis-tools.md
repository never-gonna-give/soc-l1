# โมดูล 12 — Threat Analysis Tools

เปลี่ยน indicator ดิบ (hash, IP, domain) ให้เป็นข้อมูลที่ใช้ตัดสินใจได้

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 12.1 | [Intro to Cyber Threat Intel](https://tryhackme.com/room/cyberthreatintel) | easy | ฟรี |
| 12.2 | [File and Hash Threat Intel](https://tryhackme.com/room/fileandhashthreatintel) | easy | ฟรี |
| 12.3 | [IP and Domain Threat Intel](https://tryhackme.com/room/ipanddomainthreatintel) | medium | พรีเมียม |
| 12.4 | [Invite Only](https://tryhackme.com/room/invite-only) | easy | พรีเมียม |

---

## 12.1 Intro to Cyber Threat Intel

`Data` (IP หนึ่งค่า) → `Information` (IP นี้ต่อกับเครื่องเรา) → `Intelligence` (เป็น C2 ของกลุ่มที่เล็งธุรกิจเรา ควรบล็อกและค้นย้อนหลัง)

### ระดับของ CTI
| ระดับ | ผู้ใช้ | เนื้อหา |
|---|---|---|
| Strategic | ผู้บริหาร | แนวโน้มและความเสี่ยง |
| Operational | หัวหน้าทีม, IR | แคมเปญและแรงจูงใจ |
| Tactical | SOC, engineer | TTPs |
| Technical | SOC, เครื่องมือ | IOC |

### วงจร CTI
Direction → Collection → Processing → Analysis → Dissemination → Feedback → (วนใหม่)

### มาตรฐานและกรอบ
- **STIX** รูปแบบข้อมูลภัย, **TAXII** โปรโตคอลแลกเปลี่ยน
- **ATT&CK**, **Cyber Kill Chain**
- **Diamond Model** — Adversary, Capability, Infrastructure, Victim
- **TLP 2.0** — ระดับการแชร์: `RED`, `AMBER+STRICT`, `AMBER`, `GREEN`, `CLEAR`

### เติมเต็มราย task

#### Task 2 · ชนิด indicator, แหล่งข้อมูล และ feed กับ platform

indicator ที่ L1 เจอบ่อย: IPv4/IPv6, domain/FQDN, URL, file hash, อีเมล, ร่องรอยบนเครื่อง (ชื่อไฟล์ registry)

- **IOC** ร่องรอยว่าเกิดการเจาะแล้ว
- **IOA** พฤติกรรมที่บอกว่ากำลังถูกโจมตี
- **Enrichment** เติมบริบทให้ indicator (เจ้าของ อายุ ชื่อเสียง)
- **Feed** คือรายการ indicator ที่ส่งมาต่อเนื่อง · **Platform** (เช่น MISP, OpenCTI) ใช้รวบรวม เชื่อมโยง และแชร์
- แหล่ง: ภายในองค์กร, ชุมชน/OSINT, เชิงพาณิชย์, กลุ่มแลกเปลี่ยนรายอุตสาหกรรม (ISAC)

#### Task 3 · แต่ละเฟสของวงจรด้วยตัวอย่าง

ตัวอย่างสมมติ: บริษัทกังวลเรื่อง phishing ฝ่ายการเงิน

| เฟส | ทำอะไร |
|---|---|
| Direction | กำหนดคำถาม: ทรัพย์สินอะไร ความเสี่ยงอะไร มีเครื่องมืออะไร |
| Collection | เก็บอีเมลที่รายงาน, log, feed, รายงาน vendor |
| Processing | จัดรูปแบบ ตัดซ้ำ เชื่อมโยง |
| Analysis | ตัดสินว่าเป็นแคมเปญเดียวกันไหม ควรทำอะไร |
| Dissemination | ส่งให้ผู้ใช้ข้อมูลตามระดับ TLP |
| Feedback | วัดว่าช่วยได้จริงไหม แล้วปรับคำถาม |

#### Task 4 · CVE, CVSS, NVD และการส่งข้อมูล

- **CVE** รหัสช่องโหว่ · **CVSS** คะแนนความรุนแรง · **NVD** ฐานข้อมูลของ NIST ที่รวมรายละเอียด
- **TAXII** ส่งได้สองแบบ: **Collection** (ผู้ใช้ดึงเอง) และ **Channel** (ผู้ผลิตกระจายให้ผู้ติดตาม)
- ตัวอย่างการจับคู่ ATT&CK: T1071.001 (C2 ผ่านเว็บ), T1048.003 (ส่งข้อมูลออกทางโปรโตคอลไม่เข้ารหัส)

---

## 12.2 File and Hash Threat Intel

### ชื่อไฟล์และ path
| สัญญาณ | ตัวอย่าง |
|---|---|
| นามสกุลซ้อน | `report.pdf.exe` |
| เลียนแบบไฟล์ระบบ | `scvhost.exe`, `svchost.exe` นอก `System32` |
| ตำแหน่งแปลก | `%TEMP%`, `%APPDATA%`, `C:\Users\Public` |
| ชื่อสุ่ม | `a8f3k2.exe` |
| อักขระกลับทิศ (RLO) | ทำให้นามสกุลดูผิด |

### ค้น hash
```powershell
Get-FileHash .\sample.exe -Algorithm SHA256
```
ใช้ VirusTotal, MalwareBazaar, Talos File Reputation

ใน VirusTotal ดู: จำนวน vendor ที่ตรวจเจอ, ชื่อภัย, first/last seen, signature ของไฟล์, ชื่อไฟล์อื่น, **Relations** (IP/domain ที่ติดต่อ), **Behavior**

> ผล 0 detection ไม่ได้แปลว่าสะอาด อาจเป็นไฟล์ใหม่

### Sandbox
Hybrid Analysis, ANY.RUN, Joe Sandbox: ดู process tree, ไฟล์ที่สร้าง, การต่อเครือข่าย, เทคนิค ATT&CK
ระวังการอัปโหลดไฟล์ที่มีข้อมูลองค์กร

### เติมเต็มราย task

#### Task 1 · กรอบคิดสามจังหวะ

**Verify** (ไฟล์นี้คืออะไรจริง) → **Enrich** (โลกรู้อะไรเกี่ยวกับมัน) → **Decide** (ปิด กัก หรือ escalate)

#### Task 3 · MalwareBazaar และแท็บของ VirusTotal

VirusTotal: คะแนนตรวจเจอ, ป้ายชนิดภัย, กฎตรวจจับ (YARA/Sigma), properties, domain/IP และไฟล์ที่เกี่ยวข้อง

MalwareBazaar: ค้นด้วย hash หรือป้าย, ดูตระกูลและแคมเปญ, กฎ YARA ที่ตรง, และมีตัวอย่างให้ดาวน์โหลด (เป็นของจริง จับเฉพาะใน lab แยก)

#### Task 4 · ข้อจำกัดของ sandbox

- malware ตรวจว่าอยู่ใน sandbox แล้วไม่ทำงาน
- เวลารันสั้น เห็นไม่ครบ
- traffic เข้ารหัสหรือถูกพรางอ่านไม่ได้
- ต้องการ argument หรือเงื่อนไขเฉพาะจึงทำงาน

---

## 12.3 IP and Domain Threat Intel

### Domain
| ข้อมูล | เครื่องมือ | ดูอะไร |
|---|---|---|
| DNS records | `nslookup`, `dig` | A, AAAA, MX, NS, TXT, CNAME |
| ทะเบียน | WHOIS / RDAP | อายุ domain (ใหม่มาก = เสี่ยง), registrar |
| ใบรับรอง | crt.sh | subdomain ที่เกี่ยวข้อง |
| Passive DNS | VirusTotal | เคยชี้ IP ไหน |

### IP
ASN และเจ้าของ, ประเทศ, ประเภท (hosting, residential, mobile), reputation (AbuseIPDB, Talos)

> geolocation เป็นค่าประมาณ และ IP ของ cloud/CDN ใช้ร่วมกันหลายราย บล็อกโดยไม่คิดอาจกระทบบริการปกติ

### บริการที่เปิดอยู่
**Shodan**, **Censys** บอก port, banner, ใบรับรอง — ช่วยเดาว่าเครื่องทำหน้าที่อะไร โดยเราไม่ต้องสแกนเอง

### VPN / Proxy / Tor
Spur, IPinfo, รายการ Tor exit node — ใช้ประกอบการตัดสิน login ผิดปกติ การใช้ VPN อย่างเดียวไม่ใช่หลักฐานว่าเป็นภัย

### เติมเต็มราย task

#### Task 2 · การใช้ DNS และ domain ในทางโจมตี

| เทคนิค | ความหมาย |
|---|---|
| Typosquatting | สะกดคล้ายของจริง |
| IDN / homograph | ใช้อักษรต่างภาษาที่หน้าตาเหมือน |
| CDN abuse | ซ่อนหลัง CDN ที่น่าเชื่อถือ บล็อก IP ไม่ได้ |
| TXT record | ใช้ซ่อนคำสั่งหรือข้อมูล |

#### Task 3 · ใช้ประเภท ASN ตัดสิน

| ประเภท ASN | ความหมายต่อ alert |
|---|---|
| Residential | ผู้ใช้ตามบ้าน (หรือ residential proxy) |
| Hosting | login ของคนจริงจาก datacenter น่าสงสัย |
| Cloud / CDN | ใช้ร่วมกันมาก ระวังการบล็อก |

วิเคราะห์ login: ประเทศ, ASN, ระยะทางกับครั้งก่อน · วิเคราะห์เครือข่าย: ใครในองค์กรต่อไป IP นี้อีก

#### Task 4 · อ่านใบรับรอง TLS

| ฟิลด์ | ดูอะไร |
|---|---|
| Issuer | self-signed หรือ CA ฟรีบน domain ใหม่ |
| Validity | เพิ่งออก หรืออายุแปลก |
| Subject / SAN | domain อื่นที่ใช้ใบเดียวกัน ใช้ pivot ต่อ |

Shodan/Censys ค้นด้วยค่าในใบรับรองหรือ banner เพื่อหา server อื่นของผู้โจมตี

#### Task 5 · ขั้นตอนตรวจ VPN

1. ตรวจ domain: อายุ, DNS, ใบรับรอง
2. ตรวจ IP: ASN, ประเทศ, บริการที่เปิด
3. ตรวจว่าเป็น VPN/proxy ด้วย Spur หรือ IP2Proxy
4. เทียบกับ VPN ที่องค์กรอนุญาต แล้วสรุป

---

## 12.4 Invite Only (แบบฝึกประยุกต์)

ฝึก **pivot** จาก indicator ไม่กี่ตัวไปให้เห็นทั้งแคมเปญ

```
hash ──► ชื่อไฟล์ / ไฟล์แม่ / ไฟล์ลูก
  │
  └─► IP / domain ที่ติดต่อ ──► ไฟล์อื่นที่ใช้ infrastructure เดียวกัน ──► รายงานของ vendor
```
- จดทุกข้อที่เจอพร้อมแหล่งที่มา
- แยก "ยืนยันแล้ว" กับ "สันนิษฐาน"
- ดูแท็บ Community/Relations และค้นหารายงานวิจัยที่อ้างถึง

---

## ทบทวน

1. IOC อยู่ CTI ระดับใด
2. domain อายุ 2 วันส่งอีเมลขอให้รีเซ็ตรหัส ประเมินอย่างไร
3. Diamond Model มี 4 มุมอะไรบ้าง

<details><summary>เฉลย</summary>

1. Technical
2. น่าสงสัยสูง ต้องตรวจ URL และผู้ที่คลิก
3. Adversary, Capability, Infrastructure, Victim

</details>
