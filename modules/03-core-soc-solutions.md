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

### เติมเต็มราย task

#### Task 3 · เทียบ AV กับ EDR ทีละขั้น

สถานการณ์สมมติ: ผู้ใช้เปิดเอกสารจากอีเมล

| ขั้น | สิ่งที่เกิด | Antivirus | EDR |
|---|---|---|---|
| 1 | ดาวน์โหลดเอกสาร | hash ไม่รู้จัก ปล่อยผ่าน | บันทึกที่มาของไฟล์ |
| 2 | macro ทำงาน | อาจไม่เห็น | เห็น Word สร้าง process |
| 3 | PowerShell แบบ encode | โปรแกรมของระบบ ปล่อยผ่าน | จับ command line ผิดปกติ |
| 4 | โหลด payload เข้าหน่วยความจำ | ไม่มีไฟล์ให้สแกน | เห็นพฤติกรรมในหน่วยความจำ |
| 5 | แทรกโค้ดเข้า process อื่น | ไม่เห็น | แจ้งเตือน injection |
| 6 | ต่อไป C2 | ไม่เห็น | เห็นการเชื่อมต่อ และ isolate ได้ |

#### Task 4 · หลังตรวจเจอ และการทำงานร่วมกับเครื่องมืออื่น

- เมื่อตรวจเจอ console จะสร้าง alert พร้อม severity และ process tree บางกรณีบล็อกหรือกักไฟล์อัตโนมัติ จากนั้น analyst ตรวจและสั่งตอบสนอง
- EDR ทำงานคู่กับ firewall, email gateway, DLP, IAM โดยส่งข้อมูลรวมที่ SIEM และให้ SOAR สั่งงานต่อได้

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

### เติมเต็มราย task

#### Task 2 · ข้อจำกัดเมื่อไม่มีที่รวม log

| ปัญหา | ผล |
|---|---|
| แหล่ง log จำนวนมาก | ต้องเข้าทีละเครื่อง |
| ไม่รวมศูนย์ | ค้นข้ามเครื่องไม่ได้ |
| บริบทจำกัด | log บรรทัดเดียวดูปกติ ต้องต่อกันจึงเห็นเรื่อง |
| คนวิเคราะห์ไม่ทัน | พลาดสัญญาณ |
| รูปแบบต่างกัน | อ่านและเทียบยาก |

#### Task 4 · ที่อยู่ของ log แต่ละแหล่ง

| แหล่ง | ดูที่ |
|---|---|
| Windows | Event Viewer |
| Linux: เว็บ | `/var/log/httpd`, `/var/log/apache2`, `/var/log/nginx` |
| Linux: cron | `/var/log/cron` หรือใน syslog |
| Linux: login | `/var/log/auth.log`, `/var/log/secure` |
| Linux: kernel | `/var/log/kern.log` |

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

### เติมเต็มราย task

#### Task 4 · แถบเมนูและหน้าแรก

| ส่วน | ใช้ทำ |
|---|---|
| Messages | ข้อความจากระบบ |
| Settings | ตั้งค่า instance |
| Activity | ดูสถานะ job |
| Help | คู่มือ |
| Find | ค้นภายในแอป |
| Apps panel | สลับแอป เริ่มต้นมี Search & Reporting |
| Explore Splunk | ทางลัดเพิ่มข้อมูลและเพิ่มแอป |
| Home dashboard | เลือก dashboard มาแสดงหน้าแรก (ของเราเองอยู่แท็บ Yours) |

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

### เติมเต็มราย task

#### Task 4 · แถบบนและการสร้างตารางใน Discover

- **แถบบน:** บันทึก search, เปิด search เดิม, แชร์, export
- **Time interval:** กำหนดความละเอียดของ histogram
- **Add filter:** กรองด้วยฟอร์มโดยไม่ต้องเขียน KQL
- **Create table:** เลือกฟิลด์จากแถบซ้ายเป็นคอลัมน์ แล้วบันทึกไว้ใช้ซ้ำ

#### Task 6 · หาความสัมพันธ์สองฟิลด์ในกราฟ

ลากฟิลด์ที่สองเข้าไปในตาราง เช่น `source_ip` คู่กับ `user` เพื่อดูว่า IP ใดใช้กับบัญชีใด กรองเฉพาะเหตุการณ์ล้มเหลวก่อน (เช่น action เป็น failed) จะได้ภาพการพยายามเดารหัส แล้วกด Save ตั้งชื่อให้สื่อความ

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

### เติมเต็มราย task

#### Task 2 · งานของ SOC แบบเดิม

| ด้าน | งาน |
|---|---|
| Monitoring & Detection | เฝ้าและตรวจจับตลอดเวลา |
| Recovery & Remediation | กำจัดภัยและกู้คืน |
| Threat Intelligence | ติดตามข้อมูลภัยใหม่ |
| Communication | ประสานกับ IT และผู้เกี่ยวข้อง |

#### Task 4 · Playbook แพตช์ช่องโหว่ (CVE)

```
มี CVE ใหม่
 → ประเมินความรุนแรงและหาว่าเครื่องไหนได้รับผล
 → เปิด ticket ให้เจ้าของระบบ
 → ทดสอบ patch ในสภาพแวดล้อมทดสอบ
     → ไม่ผ่าน: ใช้มาตรการชั่วคราว แล้วติดตามต่อ
     → ผ่าน: ขออนุมัติ → ติดตั้งจริง
 → สแกนยืนยันว่าแก้แล้ว → ปิด ticket
```

#### Task 5 · Workflow รับ threat intel

```
รับข้อมูลภัยใหม่
 → ดึง IOC (hash, IP, domain)
 → ตรวจความน่าเชื่อถือและตัดรายการที่เป็นบริการปกติ
 → ค้นย้อนหลังใน SIEM/EDR
     → พบ: เปิดเคสและสอบสวน
     → ไม่พบ: ใส่ watchlist
 → ส่ง IOC ไปบล็อกที่ firewall / proxy / EDR
 → บันทึกผล
```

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
