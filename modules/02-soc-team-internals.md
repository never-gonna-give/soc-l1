# โมดูล 2 — SOC Team Internals

งานประจำที่สุดของ L1: **คัดกรอง → รายงาน → ส่งต่อ → ใช้ playbook → วัดผล**

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 2.1 | [SOC L1 Alert Triage](https://tryhackme.com/room/socl1alerttriage) | easy | ฟรี |
| 2.2 | [SOC L1 Alert Reporting](https://tryhackme.com/room/socl1alertreporting) | easy | ฟรี |
| 2.3 | [SOC Workbooks and Lookups](https://tryhackme.com/room/socworkbookslookups) | easy | พรีเมียม |
| 2.4 | [SOC Metrics and Objectives](https://tryhackme.com/room/socmetricsobjectives) | easy | พรีเมียม |

---

## 2.1 SOC L1 Alert Triage

**เรียนจบแล้วต้องทำได้:** หยิบ alert มาตัดสินได้อย่างเป็นระบบ

### Event → Log → Alert
- **Event** — สิ่งที่เกิดขึ้น เช่น ผู้ใช้ login
- **Log** — บันทึกของ event
- **Alert** — กฎตรวจพบว่า event (หรือชุด event) น่าสงสัย

องค์กรมี event หลายล้านต่อวัน แต่คนดูได้แค่ alert จึงต้องมีกฎที่ดี

### ส่วนประกอบของ alert
| ฟิลด์ | ความหมาย |
|---|---|
| Time | เวลาเกิดเหตุ (ระวัง timezone) กับเวลาสร้าง alert |
| Name | ชื่อกฎ |
| Severity | Low / Medium / High / Critical |
| Status | New → In Progress → Closed |
| Verdict | True Positive / False Positive |
| Assignee | คนรับผิดชอบ |
| Description | กฎจับอะไร ทำไมถึงสำคัญ |
| Fields | user, host, IP, command line, hash ฯลฯ |

### การจัดลำดับ
1. **กรอง** เอาเฉพาะ alert ที่ยังไม่มีคนรับ
2. **เรียงตาม severity** — Critical ก่อน
3. ถ้าเท่ากัน **เอาอันเก่าก่อน** เพราะผู้โจมตีอาจไปไกลแล้ว

### ขั้นตอน triage
1. **รับเคส** — ใส่ชื่อตัวเอง เปลี่ยนเป็น In Progress
2. **อ่าน** ชื่อกฎ คำอธิบาย และฟิลด์สำคัญ
3. **สอบสวน**
   - ใคร (user) ที่ไหน (host) ทำอะไร เมื่อไร
   - ดู event ก่อนและหลังช่วงเวลานั้น
   - เทียบพฤติกรรมปกติของ user/host
   - ตรวจ IP, domain, hash กับ threat intel
4. **ตัดสิน** verdict
5. **ปิดหรือ escalate** พร้อมคอมเมนต์

### สี่ผลลัพธ์ของการตรวจจับ
| | เกิดภัยจริง | ไม่มีภัย |
|---|---|---|
| **มี alert** | True Positive | False Positive (เสียเวลา) |
| **ไม่มี alert** | False Negative (อันตรายที่สุด) | True Negative |

---

## 2.2 SOC L1 Alert Reporting

**เรียนจบแล้วต้องทำได้:** เขียนรายงานที่ L2 อ่านแล้วทำต่อได้ทันที

### เส้นทางของ alert
`Alert จำนวนมาก → L1 กรอง FP ออก → ที่เหลือรายงาน → escalate → L2 ตอบสนอง`

### รายงานมีไว้ทำไม
- ส่งบริบทให้ L2 ไม่ต้องสอบสวนซ้ำ
- เก็บประวัติ (log อาจหมดอายุ แต่ ticket ยังอยู่)
- ฝึกคิดให้เป็นระบบ

### โครง 5W
- **Who** — user/บัญชีไหน
- **What** — ทำอะไร คำสั่ง/ไฟล์/การเชื่อมต่อใด
- **When** — เวลาเริ่มและสิ้นสุด
- **Where** — host, IP, เว็บไซต์
- **Why** — ทำไมจึงตัดสินแบบนี้ (สำคัญที่สุด)

### ตัวอย่างรายงาน (สมมติ)
```
Verdict : True Positive — แนะนำ escalate
Who     : user j.doe
What    : เปิดไฟล์แนบ invoice.docm แล้ว WINWORD.EXE สั่งรัน powershell.exe แบบ encoded
When    : 2026-03-04 09:12:05 UTC
Where   : WS-FIN-07 (10.10.5.23)
Why     : โปรแกรม Office ไม่ควรสร้าง process PowerShell และมีการต่อออก
          ไปยัง domain ที่เพิ่งจดใหม่ภายใน 30 วินาทีถัดมา
IOC     : hash ของไฟล์, domain ปลายทาง, command line
Action ที่แนะนำ : isolate เครื่อง, reset รหัสผ่าน, ค้นผู้รับอีเมลคนอื่น
```

### ควร escalate เมื่อ
- มีสัญญาณการโจมตีสำเร็จ (รัน malware, บัญชีถูกยึด, ข้อมูลออก)
- ต้องทำ remediation เช่น กักกันเครื่อง ลบ malware
- ต้องติดต่อลูกค้า ผู้บริหาร หรือหน่วยงานภายนอก
- ยังไม่เข้าใจ alert หลังพยายามตามสมควรแล้ว — ถามดีกว่าเดา

### การสื่อสารในสถานการณ์พิเศษ
- ติดต่อ L2 ไม่ได้และเรื่องด่วน → ใช้รายชื่อฉุกเฉิน ไล่ไป L3 หรือ manager
- สงสัยว่าบัญชีแชตของผู้ใช้ถูกยึด → **อย่าติดต่อผ่านช่องทางนั้น** ใช้โทรศัพท์
- alert ทะลักพร้อมกันมาก → จัดลำดับตาม severity และแจ้งหัวหน้ากะ
- พบว่าตัวเองเคยตัดสินผิด → แจ้งทันที ผู้โจมตีอาจเงียบอยู่หลายวัน
- log ไม่เข้า SIEM หรือ parse ผิด → รายงาน SOC engineer

---

## 2.3 SOC Workbooks and Lookups

**เรียนจบแล้วต้องทำได้:** หาบริบทขององค์กรมาประกอบการตัดสิน

### Identity inventory
ข้อมูลผู้ใช้และบัญชีบริการ: ตำแหน่ง แผนก สถานที่ทำงาน สิทธิ์
แหล่งที่มา: Active Directory, ผู้ให้บริการ SSO (Entra ID, Okta), ระบบ HR, เอกสารที่ทีมทำเอง

### Asset inventory
ข้อมูลเครื่อง: ชื่อ เจ้าของ หน้าที่ IP ระบบปฏิบัติการ ความสำคัญ
แหล่งที่มา: AD, ระบบจัดการอุปกรณ์ (MDM), EDR, CMDB, เอกสาร IT

> ตัวอย่าง: login จากต่างประเทศตอนตีสาม อาจปกติถ้าผู้ใช้เป็นพนักงานที่กำลังเดินทาง และผิดปกติมากถ้าเป็นบัญชีบริการ

### Network diagram
บอกว่า subnet ไหนคืออะไร เช่น VPN pool, DMZ, เครือข่ายสำนักงาน, เครือข่ายฐานข้อมูล ช่วยตอบว่า IP นี้คือใคร และการเคลื่อนที่จากจุด A ไป B สมเหตุสมผลหรือไม่

```
Internet ─ Firewall ─┬─ DMZ        (web, mail gateway)
                     ├─ VPN pool   (พนักงานระยะไกล)
                     ├─ Office LAN (เครื่องพนักงาน)
                     └─ Server VLAN ─ Database VLAN
```

### Workbook (playbook / runbook)
ขั้นตอนสอบสวน alert แต่ละชนิด ทำให้ L1 ทุกคนตรวจเหมือนกันและไม่ตกหล่น โครงทั่วไป 3 ช่วง

1. **Enrichment** — ดึงข้อมูล user/asset/threat intel
2. **Investigation** — ดู log ตามประเด็นที่กำหนด แล้วตัดสิน
3. **Escalation / Action** — ส่งต่อ แจ้งผู้ใช้ หรือปิด

ตัวอย่าง workbook "login ผิดปกติ"
1. หา user ใน identity inventory
2. ตรวจ IP: ประเทศ ASN เป็น VPN/proxy หรือไม่
3. ดูประวัติ login 30 วัน
4. มี MFA ผ่านหรือไม่ หลัง login ทำอะไร
5. ถ้าผิดปกติ ยืนยันกับผู้ใช้ผ่านช่องทางอื่น แล้ว escalate

---

## 2.4 SOC Metrics and Objectives

**เรียนจบแล้วต้องทำได้:** อ่านตัวชี้วัด SOC และเสนอวิธีปรับปรุง

### ตัวชี้วัดหลัก
| ตัวชี้วัด | สูตร/ความหมาย | ปัญหาที่สะท้อน |
|---|---|---|
| Alerts Count | จำนวน alert ต่อกะ | มากไป = ล้า, น้อยผิดปกติ = log หาย |
| False Positive Rate | FP ÷ alert ทั้งหมด | สูง = กฎต้องจูน คนเริ่มมองข้าม |
| Alert Escalation Rate | alert ที่ส่ง L2 ÷ ทั้งหมด | สูง = L1 ไม่มั่นใจ, ต่ำมาก = อาจพลาด |
| Threat Detection Rate | ภัยที่จับได้ ÷ ภัยทั้งหมด | ต้องใกล้ 100% |

### ตัวชี้วัดด้านเวลา (ตามสัญญา SLA)
| ตัวชี้วัด | ช่วงที่วัด |
|---|---|
| MTTD (Mean Time To Detect) | โจมตีเกิด → มี alert |
| MTTA (Mean Time To Acknowledge) | มี alert → L1 รับเคส |
| MTTR (Mean Time To Respond) | รับเคส/ตรวจพบ → หยุดภัยได้ |

> แต่ละองค์กรนิยามจุดเริ่มและจุดจบไม่เหมือนกัน ให้อ่านนิยามใน SLA ของตัวเองเสมอ

### วิธีปรับปรุง
| อาการ | แนวทาง |
|---|---|
| MTTD สูง | ให้กฎรันถี่ขึ้น ตรวจความล่าช้าของการส่ง log |
| MTTA สูง | แจ้งเตือนเรียลไทม์ กระจายคิวให้เท่ากัน |
| MTTR สูง | ทำ playbook ให้ชัด ใช้ SOAR ซ้อมรับมือ |
| FP สูง | จูนกฎ ยกเว้นกิจกรรมที่ยืนยันแล้วว่าปกติ |

---

## ทบทวน

1. alert สองอัน severity เท่ากัน ควรหยิบอันไหนก่อน
2. ผลลัพธ์แบบไหนอันตรายที่สุด
3. alert 100 รายการ เป็น FP 80 รายการ FP rate เท่าไร และควรทำอะไร
4. ทำไมไม่ควรทักแชตไปถามผู้ใช้ที่สงสัยว่าบัญชีถูกยึด

<details><summary>เฉลย</summary>

1. อันที่เก่ากว่า
2. False Negative
3. 80% — ส่งให้ engineer จูนกฎ และหาสาเหตุ FP ที่ซ้ำ
4. คนที่อ่านอาจเป็นผู้โจมตี ทำให้เขารู้ตัว

</details>
