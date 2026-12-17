# โมดูล 3 — Core SOC Solutions

เครื่องมือหลักของ SOC: **EDR** (เห็นในเครื่อง), **SIEM** (เห็นทั้งองค์กร), **SOAR** (ทำงานซ้ำให้อัตโนมัติ)

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 3.1 | [Introduction to EDR](https://tryhackme.com/room/introductiontoedrs) | easy | ฟรี |
| 3.2 | [Introduction to SIEM](https://tryhackme.com/room/introtosiem) | easy | ฟรี |
| 3.3 | [Splunk: The Basics](https://tryhackme.com/room/splunk101) | easy | พรีเมียม |
| 3.4 | [Elastic Stack: The Basics](https://tryhackme.com/room/investigatingwithelk101) | medium | พรีเมียม |
| 3.5 | [Introduction to SOAR](https://tryhackme.com/room/soar) | medium | พรีเมียม |

---

## 3.1 Introduction to EDR

**เรียนจบแล้วต้องทำได้:** อธิบายว่า EDR เห็นอะไร ตอบสนองอะไรได้ และอ่าน process tree เป็น

### EDR คืออะไร
Endpoint Detection and Response คือ agent บนเครื่อง ส่งข้อมูลกิจกรรมไปยัง console กลาง จุดเด่น 3 ข้อ

- **Visibility** — เห็น process tree, ไฟล์, registry, การเชื่อมต่อ ย้อนหลังได้
- **Detection** — จับทั้ง signature และพฤติกรรม
- **Response** — สั่งการจากระยะไกลได้

### ต่างจาก Antivirus อย่างไร
| Antivirus | EDR |
|---|---|
| เทียบ signature ของไฟล์ | ดูพฤติกรรมต่อเนื่อง |
| บล็อกไฟล์ที่รู้จัก | จับ fileless, living off the land |
| แจ้งว่าเจอไวรัส | เล่าทั้งสายเหตุการณ์ |

AV เหมือนคนเฝ้าประตูที่ตรวจบัตรตามบัญชีดำ EDR เหมือนกล้องวงจรปิดที่มีคนคอยดูพฤติกรรมข้างใน

### ส่วนประกอบและข้อมูลที่เก็บ (telemetry)
`Agent/Sensor บนเครื่อง → Cloud/Server วิเคราะห์ → Console ให้ analyst`

- การสร้างและจบ process พร้อม command line
- การเชื่อมต่อเครือข่าย
- การสร้าง/แก้/ลบไฟล์
- การแก้ registry
- การโหลด DLL และการแทรกโค้ดข้าม process
- การ login

### วิธีตรวจจับ
Behavioral detection, anomaly detection, IOC matching, การ map กับ MITRE ATT&CK และ machine learning

### การตอบสนอง
- **Isolate host** — ตัดเครือข่าย เหลือแค่ช่องคุยกับ EDR
- **Kill process**
- **Quarantine file**
- **Remote shell / Live response**
- **เก็บ artifact** เช่น memory dump, event log

### อ่าน process tree
```
explorer.exe
 └─ outlook.exe
     └─ winword.exe  "invoice.docm"
         └─ powershell.exe -nop -w hidden -enc <base64>
             └─ (เชื่อมต่อออก 203.0.113.10:443)
```
สัญญาณอันตราย: Office แตก shell, path แปลก (`%TEMP%`, `%APPDATA%`), command ถูก encode, ชื่อเลียนแบบ (`svch0st.exe`), parent ผิดปกติ (ปกติ `svchost.exe` มี parent เป็น `services.exe`)

### ลำดับสอบสวน alert บน EDR
อ่านคำอธิบาย → ดู process tree ย้อนถึงต้นทาง → ตรวจ hash/reputation → ดูเครือข่ายและไฟล์ที่ถูกสร้าง → ตัดสิน → ตอบสนอง/escalate

---

## 3.2 Introduction to SIEM

**เรียนจบแล้วต้องทำได้:** อธิบายเส้นทางของ log จนกลายเป็น alert

### ปัญหาที่ SIEM แก้
log กระจายหลายเครื่อง รูปแบบต่างกัน ปริมาณมหาศาล และเครื่องที่ถูกยึดอาจถูกลบ log — จึงต้องรวมไว้ที่เดียว

### แหล่ง log
| ประเภท | ตัวอย่าง |
|---|---|
| Host-centric | Windows Event Log, Sysmon, Linux syslog, auditd |
| Network-centric | firewall, IDS/IPS, proxy, DNS, VPN |

### ความสามารถของ SIEM
`Ingest → Parse/Normalize → Index → Correlate → Alert → Dashboard/Report`

- **Normalization** — ทำชื่อฟิลด์ให้เหมือนกัน เช่น `src_ip`
- **Correlation** — เชื่อมหลาย event เช่น login ล้มเหลวหลายครั้ง **แล้ว** สำเร็จ

### วิธีนำ log เข้า
Agent/Forwarder, Syslog, อัปโหลดไฟล์ด้วยมือ, port forwarding, API ของ cloud

### ตัวอย่างกฎ
| เงื่อนไข | สงสัยว่า |
|---|---|
| EventID 1102 หรือ 104 | มีการล้าง log |
| EventID 4625 หลายครั้งใน 5 นาที | brute force |
| process ชื่อ `whoami` จากบัญชี web server | web shell |
| ข้อมูลออกเกินเกณฑ์ต่อชั่วโมง | exfiltration |

### เมื่อ alert เด้ง
ดู event ที่ทำให้กฎทำงาน → เช็กเงื่อนไขของกฎ → ตัดสิน FP (แจ้งจูนกฎ) หรือ TP (สอบสวนต่อ ติดต่อเจ้าของเครื่อง กักกัน)

---

## 3.3 Splunk: The Basics

**เรียนจบแล้วต้องทำได้:** ค้นหาและสรุปข้อมูลใน Splunk

### ส่วนประกอบ
| ส่วน | หน้าที่ |
|---|---|
| Forwarder | agent ส่ง log (Universal = เบา, Heavy = parse ก่อนส่ง) |
| Indexer | รับ แยกฟิลด์ เก็บเป็น event |
| Search Head | ที่ผู้ใช้ค้นหาด้วย SPL |

### หน้าจอที่ใช้
Splunk Bar, Apps panel, **Search & Reporting**, ปุ่ม **Add Data** (Upload / Monitor / Forward)

ขั้นตอนอัปโหลดไฟล์: เลือกไฟล์ → กำหนด source type → ตั้ง host และ index → ตรวจทาน → เริ่มค้น

### SPL พื้นฐาน
```spl
index=windows EventCode=4625
| stats count by Account_Name, src_ip
| where count > 10
| sort - count
```

| คำสั่ง | ใช้ทำ |
|---|---|
| `search` | กรอง |
| `table` | เลือกคอลัมน์ |
| `fields` | เก็บ/ตัดฟิลด์ |
| `dedup` | ตัดรายการซ้ำ |
| `stats` | สรุป (count, sum, dc) |
| `top` / `rare` | ค่าที่พบบ่อย/น้อยที่สุด |
| `timechart` | กราฟตามเวลา |
| `sort`, `head` | เรียง, เอาบางส่วน |

> ตั้ง **time range** ให้ถูกก่อนค้นทุกครั้ง และชื่อฟิลด์ขึ้นกับ source type

---

## 3.4 Elastic Stack: The Basics

**เรียนจบแล้วต้องทำได้:** ใช้ Kibana Discover และเขียน KQL

### ELK
| ส่วน | หน้าที่ |
|---|---|
| Elasticsearch | เก็บและค้นข้อมูล (JSON documents) |
| Logstash | รับ → กรอง/แปลง → ส่ง |
| Beats / Elastic Agent | ตัวส่งข้อมูลบนเครื่อง (Winlogbeat, Filebeat, Packetbeat) |
| Kibana | หน้าเว็บค้นหาและสร้างภาพ |

### Discover tab
- เลือก **data view / index pattern** ให้ถูก
- ตั้งช่วงเวลา
- แถบฟิลด์ซ้ายมือ: ดูค่าที่พบบ่อย กรองด้วยปุ่ม +/−
- ดู histogram หายอดพุ่ง
- จัดคอลัมน์และบันทึก search

### KQL
```
source.ip : "10.10.10.5"
winlog.event_id : (4624 or 4625)
user.name : admin and not source.ip : 10.0.0.*
url.path : *login*
destination.port >= 1024
"encodedcommand"
```
- `and`, `or`, `not`, วงเล็บ, wildcard `*`
- ค้นข้อความเปล่า = free text ค้นทุกฟิลด์
- `field : value` = ค้นเฉพาะฟิลด์

### Visualization และ Dashboard
สร้างตาราง แท่ง วงกลม จากฟิลด์ (เช่น failed login แยกตาม user และ source IP) บันทึก แล้วนำหลายอันมารวมเป็น dashboard

---

## 3.5 Introduction to SOAR

**เรียนจบแล้วต้องทำได้:** อธิบายว่า SOAR ลดงานซ้ำอย่างไร และออกแบบ playbook ง่าย ๆ

### ปัญหาของ SOC แบบเดิม
alert ล้น, เครื่องมือแยกกันต้องสลับจอ, ขั้นตอนอยู่ในหัวคน, ขาดคน

### SOAR = 3 ความสามารถ
- **Orchestration** — เชื่อมเครื่องมือผ่าน API
- **Automation** — ทำขั้นตอนซ้ำโดยไม่ต้องกด
- **Response** — สั่งการตอบสนองจากที่เดียว พร้อมจัดการ ticket

### ตัวอย่าง playbook: อีเมล phishing
```
รับรายงาน
 → ดึง URL, attachment, sender
 → ตรวจ reputation
 → ถ้าอันตราย: ลบอีเมลจากทุกกล่อง + บล็อก domain + ตรวจว่าใครคลิก
     → ถ้ามีคนคลิก: เปิดเคสให้คน reset รหัสผ่าน / isolate
 → ถ้าไม่ชัด: ส่งให้ analyst ตัดสิน
 → ถ้าปกติ: ตอบผู้รายงานแล้วปิด
```

> SOAR ไม่ได้แทนคน ขั้นที่กระทบธุรกิจ (เช่น ปิดบัญชีผู้บริหาร, isolate server หลัก) ควรมีคนอนุมัติ

---

## ทบทวน

1. ต้องการดูว่า PowerShell ถูกสั่งโดย process ใด ใช้เครื่องมือไหนสะดวกที่สุด
2. เขียน SPL นับ login ล้มเหลวแยกตาม user
3. KQL สำหรับ event 4625 ของ user ชื่อ admin
4. Orchestration กับ Automation ต่างกันอย่างไร

<details><summary>เฉลย</summary>

1. EDR (ดู process tree)
2. `index=* EventCode=4625 | stats count by Account_Name`
3. `winlog.event_id : 4625 and user.name : "admin"`
4. Orchestration คือเชื่อมหลายเครื่องมือให้ทำงานร่วมกัน Automation คือให้ขั้นตอนรันเอง

</details>
