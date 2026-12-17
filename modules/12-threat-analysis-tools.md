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
