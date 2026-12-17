# โมดูล 1 — Blue Team Introduction

รู้จักทีมป้องกัน (Blue Team), บทบาทของ SOC และ "พื้นผิวการโจมตี" สองด้านหลัก คือ **คน** และ **ระบบ**

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 1.1 | [Security Analyst Intro](https://tryhackme.com/room/jrsecanalystintrouxo) | easy | ฟรี |
| 1.2 | [SOC Role in Blue Team](https://tryhackme.com/room/socroleinblueteam) | easy | ฟรี |
| 1.3 | [Humans as Attack Vectors](https://tryhackme.com/room/humansattackvectors) | easy | พรีเมียม |
| 1.4 | [Systems as Attack Vectors](https://tryhackme.com/room/systemsattackvectors) | easy | พรีเมียม |

---

## 1.1 Security Analyst Intro

**เรียนจบแล้วต้องทำได้:** อธิบายว่า SOC คืออะไร และ Security Analyst ทำอะไรในหนึ่งกะ

### SOC คืออะไร
SOC (Security Operations Center) คือทีมที่เฝ้าระวังระบบขององค์กรตลอด 24 ชั่วโมง มีหน้าที่หลัก 4 อย่าง

1. **Monitor** — ดู log และ alert จากทุกแหล่ง
2. **Detect** — แยกให้ออกว่าเหตุการณ์ไหนผิดปกติ
3. **Investigate** — หาว่าเกิดอะไรขึ้น กระทบใคร ลามแค่ไหน
4. **Respond** — หยุดความเสียหายและส่งต่อให้ทีมที่เกี่ยวข้อง

SOC ตั้งอยู่บน 3 เสาหลัก: **People** (คน), **Process** (ขั้นตอน/playbook), **Technology** (SIEM, EDR, SOAR ฯลฯ) ขาดเสาใดเสาหนึ่ง SOC จะทำงานไม่ได้

### หนึ่งวันของ SOC L1
- รับช่วงกะ: อ่าน handover ว่ามีเคสค้างอะไร
- หยิบ alert จากคิว เรียงตามความรุนแรง
- ตรวจสอบหลักฐาน แล้วตัดสินว่า **True Positive** หรือ **False Positive**
- ปิดเคสพร้อมเขียนเหตุผล หรือ escalate ให้ L2
- บันทึกสิ่งที่ควรปรับ เช่น กฎที่เด้งผิดบ่อย

### ทักษะที่ต้องมีก่อนสมัครงาน
| กลุ่ม | ตัวอย่าง |
|---|---|
| Networking | TCP/IP, DNS, HTTP, port ที่พบบ่อย |
| Operating System | Windows event log, Linux command line |
| Security พื้นฐาน | ชนิด malware, phishing, เทคนิคการโจมตี |
| เครื่องมือ | SIEM (Splunk/Elastic), EDR, Wireshark |
| การสื่อสาร | เขียนรายงานสั้น ชัด มีหลักฐาน |

### เติมเต็มราย task

#### Task 3 · เส้นทางเตรียมตัวเป็น Analyst

ลำดับที่แนะนำ (ไม่จำเป็นต้องมีวุฒิตรงสาย แต่ต้องพิสูจน์ทักษะได้)

1. พื้นฐาน IT: ฮาร์ดแวร์, ระบบไฟล์, สิทธิ์ผู้ใช้
2. Networking: TCP/IP, DNS, HTTP, subnet
3. OS: Windows และ Linux ระดับอ่าน log ได้
4. พื้นฐาน security และเครื่องมือ SOC (SIEM, EDR)
5. ฝึกจริง: lab, CTF สายป้องกัน, ตั้ง home lab
6. เก็บผลงาน: เขียนรายงานการสอบสวนจาก lab
7. ใบรับรองระดับต้น เช่น SAL1, Security+, BTL1

---

## 1.2 SOC Role in Blue Team

**เรียนจบแล้วต้องทำได้:** บอกได้ว่า SOC อยู่ตรงไหนในองค์กร และเส้นทางอาชีพต่อจาก L1

### ลำดับชั้นความรับผิดชอบ
```
CEO
 └─ CISO (หัวหน้าฝ่ายความปลอดภัยข้อมูล)
     ├─ Red Team   — จำลองการโจมตี (pentest, red teaming)
     ├─ Blue Team  — ป้องกันและตอบสนอง (SOC, IR, engineering)
     └─ GRC        — นโยบาย ความเสี่ยง การปฏิบัติตามข้อกำหนด
```

### ใครอยู่ใน Blue Team
| บทบาท | งานหลัก |
|---|---|
| SOC L1 | คัดกรอง alert ด่านแรก |
| SOC L2 | สอบสวนเชิงลึก กักกันเครื่อง |
| SOC L3 / Threat Hunter | ล่าภัยที่ยังไม่มี alert, เคสซับซ้อน |
| SOC Engineer | ดูแล SIEM/EDR, เขียนกฎตรวจจับ |
| SOC Manager | คน กระบวนการ ตัวชี้วัด |
| Incident Responder (CIRT/CSIRT) | รับมือเหตุใหญ่ |
| Threat Intelligence Analyst | ติดตามกลุ่มผู้โจมตีและ IOC |
| Digital Forensics Analyst | เก็บและวิเคราะห์หลักฐาน |

### SOC ภายในกับ MSSP
- **Internal SOC** — ดูแลองค์กรเดียว เรียนรู้ระบบได้ลึก
- **MSSP** — รับดูแลหลายลูกค้า เจอ alert หลากหลายและปริมาณมาก เหมาะกับการเก็บประสบการณ์เร็ว

### เส้นทางเติบโต
`L1 → L2 → L3 / IR / Threat Hunting / Detection Engineering / Threat Intel → Lead / Manager`

### เติมเต็มราย task

#### Task 3 · บทบาทเฉพาะทางอื่นใน Blue Team

| บทบาท | งานหลัก |
|---|---|
| CIRT / CSIRT | ทีมรับมือเหตุการณ์ เข้ามาเมื่อเหตุเกินมือ SOC |
| AppSec Engineer | ดูแลความปลอดภัยของซอฟต์แวร์ที่องค์กรพัฒนา |
| AI Researcher | ศึกษาภัยต่อระบบ AI และการนำ AI มาช่วยป้องกัน |

---

## 1.3 Humans as Attack Vectors

**เรียนจบแล้วต้องทำได้:** จำแนกการโจมตีที่เล็งคน และรู้ว่า SOC ช่วยป้องกันอย่างไร

### ทำไมคนจึงเป็นเป้า
หลอกคนให้กดลิงก์หรือบอกรหัสผ่าน มักถูกและง่ายกว่าเจาะระบบที่อัปเดตดีแล้ว ผู้โจมตีใช้แรงกดดันทางจิตวิทยา ได้แก่ **ความเร่งด่วน**, **อำนาจ** (อ้างว่าเป็นผู้บริหาร), **ความกลัว**, **ความโลภ**, **ความอยากช่วย**

### รูปแบบที่พบบ่อย
| รูปแบบ | ลักษณะ |
|---|---|
| Phishing | อีเมลหว่านจำนวนมาก |
| Spear Phishing | เจาะจงบุคคล มีข้อมูลเป้าหมาย |
| Whaling | เล็งผู้บริหาร |
| Smishing / Vishing | ผ่าน SMS / โทรศัพท์ |
| BEC | สวมรอยอีเมลธุรกิจเพื่อให้โอนเงิน |
| Impersonation | ปลอมเป็น IT support หรือเพื่อนร่วมงาน |
| Deepfake | ปลอมเสียง/ภาพด้วย AI |
| Malicious download | ซอฟต์แวร์เถื่อนหรือโปรแกรมปลอมที่ฝัง malware |
| USB baiting | ทิ้ง USB ให้คนเก็บไปเสียบ |

### การป้องกัน
- **ลดโอกาสถึงมือ:** email filter, web filter, บล็อกไฟล์แนบเสี่ยง
- **ลดความเสียหายเมื่อพลาด:** MFA, สิทธิ์เท่าที่จำเป็น (least privilege), EDR
- **สร้างความตระหนัก:** อบรม, ซ้อม phishing, มีช่องทางรายงานที่ง่าย และไม่ลงโทษคนที่รายงาน

> มุม SOC: เมื่อผู้ใช้บอกว่า "กดไปแล้ว" ให้ถามต่อทันทีว่า กดตอนไหน กรอกข้อมูลอะไร เปิดไฟล์หรือไม่ แล้วตรวจ proxy log, sign-in log และ process บนเครื่อง

### เติมเต็มราย task

#### Task 4 · แยก Mitigation กับ Detection

| | เป้าหมาย | ตัวอย่าง |
|---|---|---|
| Mitigation | ลดโอกาสหรือความเสียหายก่อนเกิดเหตุ | anti-phishing, อบรมพนักงาน, MFA |
| Detection | รู้ตัวเมื่อเกิดเหตุ | alert จาก EDR/antivirus, รายงานจากผู้ใช้, sign-in log |

หลัก **Trust but verify**: คำขอที่เร่งด่วนหรือผิดปกติ (โอนเงิน, ขอรหัส, ขอ reset MFA) ต้องยืนยันผ่านช่องทางที่สองซึ่งเรารู้จักอยู่แล้ว ไม่ใช่เบอร์หรือลิงก์ที่คำขอนั้นให้มา

---

## 1.4 Systems as Attack Vectors

**เรียนจบแล้วต้องทำได้:** แยก vulnerability กับ misconfiguration และรู้วิธีรับมือแต่ละแบบ

### "ระบบ" หมายถึงอะไร
ทุกอย่างที่โจมตีได้โดยไม่ต้องอาศัยการหลอกคน เช่น laptop, server, VM บน cloud, อุปกรณ์เครือข่าย, web application, SaaS

### การโจมตีระบบ
- **Human-led** — ผู้โจมตีอาศัยความผิดพลาดของคน (เช่น รหัสผ่านรั่ว)
- **Vulnerability exploitation** — ใช้ช่องโหว่ซอฟต์แวร์
- **Supply chain** — แทรกโค้ดอันตรายผ่าน library หรือผู้ให้บริการที่เราไว้ใจ
- **Misconfiguration abuse** — ใช้การตั้งค่าที่ผิด

### Vulnerability
ข้อบกพร่องในตัวซอฟต์แวร์ ระบุด้วยรหัส **CVE** และให้คะแนนความรุนแรงด้วย **CVSS** (0–10)

- ช่องโหว่ที่ถูกใช้โจมตีก่อนมี patch เรียก **zero-day**
- รับมือ: patch, จำกัดการเข้าถึง, ใส่กฎ WAF/IPS ชั่วคราว, เฝ้า log หาร่องรอยการใช้ช่องโหว่

### Misconfiguration
ซอฟต์แวร์ไม่มีบั๊ก แต่ตั้งค่าไม่ปลอดภัย เช่น

- ใช้รหัสผ่านเริ่มต้นหรือรหัสเดาง่าย
- เปิด RDP/SSH/ฐานข้อมูลออกอินเทอร์เน็ต
- storage บน cloud เปิดสาธารณะ
- บัญชีมีสิทธิ์เกินจำเป็น

รับมือ: hardening ตาม baseline (เช่น CIS Benchmarks), สแกนการตั้งค่าเป็นประจำ, ทำ pentest

---

## ทบทวน

1. 3 เสาหลักของ SOC คืออะไร
2. ต่างกันอย่างไรระหว่าง Spear Phishing กับ Whaling
3. เปิดฐานข้อมูลออกอินเทอร์เน็ตโดยไม่มีรหัสผ่าน เป็น vulnerability หรือ misconfiguration

<details><summary>เฉลย</summary>

1. People, Process, Technology
2. Spear Phishing เจาะจงบุคคลใดก็ได้ ส่วน Whaling คือ spear phishing ที่เล็งผู้บริหารระดับสูง
3. Misconfiguration

</details>
