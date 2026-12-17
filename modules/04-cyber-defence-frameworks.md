# โมดูล 4 — Cyber Defence Frameworks

กรอบความคิดที่ช่วยตอบว่า "ผู้โจมตีอยู่ขั้นไหน ใช้วิธีอะไร และเราควรตรวจจับตรงไหน"

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 4.1 | [Pyramid Of Pain](https://tryhackme.com/room/pyramidofpainax) | easy | ฟรี |
| 4.2 | [Cyber Kill Chain](https://tryhackme.com/room/cyberkillchainzmt) | easy | ฟรี |
| 4.3 | [Unified Kill Chain](https://tryhackme.com/room/unifiedkillchain) | easy | ฟรี |
| 4.4 | [MITRE](https://tryhackme.com/room/mitre) | medium | พรีเมียม |
| 4.5 | [Summit](https://tryhackme.com/room/summit) | easy | พรีเมียม |
| 4.6 | [Eviction](https://tryhackme.com/room/eviction) | easy | พรีเมียม |

---

## 4.1 Pyramid of Pain

**แนวคิด (David Bianco):** ยิ่งเราตรวจจับสิ่งที่อยู่สูงในพีระมิด ผู้โจมตียิ่งเปลี่ยนยากและ "เจ็บ" มาก

```
            /  TTPs              \   เจ็บที่สุด — ต้องเปลี่ยนวิธีทำงาน
           /   Tools              \  ยาก — ต้องหา/เขียนเครื่องมือใหม่
          /    Network/Host        \ น่ารำคาญ — ต้องแก้ร่องรอย
         /     Artifacts            \
        /      Domain Names          \ ง่าย — จดใหม่ได้ แต่เสียเงินเสียเวลา
       /       IP Addresses           \ ง่าย — เปลี่ยน proxy/VPN
      /        Hash Values             \ เล็กน้อยมาก — แก้ 1 byte ก็เปลี่ยน
```

| ชั้น | ตัวอย่าง | สิ่งที่ต้องรู้ |
|---|---|---|
| Hash | MD5, SHA-1, SHA-256 | แม่นมากแต่หลบง่าย MD5/SHA-1 ชนกันได้ จึงควรใช้ SHA-256 ส่วน fuzzy hash (ssdeep) ช่วยหาไฟล์คล้ายกัน |
| IP | C2 server | ผู้โจมตีใช้ Fast Flux ผูก domain กับ IP จำนวนมากหมุนเวียน |
| Domain | `evil-update[.]com` | ระวัง Punycode (`xn--`) ที่ตัวอักษรหน้าตาเหมือนกัน และ URL shortener |
| Host artifacts | registry key, ชื่อไฟล์ที่ถูกวาง, scheduled task | ตรวจด้วย EDR/Sysmon |
| Network artifacts | User-Agent แปลก, URI pattern, C2 beacon | ตรวจด้วย proxy log, PCAP, IDS |
| Tools | backdoor, password cracker | ใช้ YARA, fuzzy hash, signature |
| TTPs | Pass-the-Hash, spear phishing | อ้างอิง MITRE ATT&CK |

### เติมเต็มราย task

#### Task 4 · ดู domain จากรายงาน sandbox

ในรายงาน sandbox (เช่น ANY.RUN) ดูสามแท็บ
- **HTTP Requests** — ขอ URL อะไร ได้ไฟล์อะไรกลับมา
- **Connections** — process ไหนต่อไป IP/port ใด
- **DNS Requests** — ถามชื่ออะไร (ถามก่อนต่อจริง จึงเห็น C2 แม้ต่อไม่สำเร็จ)

---

## 4.2 Cyber Kill Chain

**แนวคิด (Lockheed Martin):** การโจมตีเป็นลำดับขั้น ตัดได้ขั้นใดขั้นหนึ่งก็หยุดการโจมตีได้

| ขั้น | ผู้โจมตีทำ | ป้องกัน/ตรวจจับ |
|---|---|---|
| 1. Reconnaissance | เก็บข้อมูลเป้าหมาย (OSINT, เก็บอีเมล, สแกน) | ลดข้อมูลที่เปิดเผย, ดู log การสแกน |
| 2. Weaponization | สร้าง payload เช่น เอกสารมี macro | threat intel เรื่อง builder และเอกสารอันตราย |
| 3. Delivery | อีเมล, USB, watering hole | email/web filter, ควบคุม USB |
| 4. Exploitation | โค้ดเริ่มทำงานผ่านช่องโหว่หรือคนกดเปิด | patch, EDR, ปิด macro |
| 5. Installation | ฝัง backdoor, service, run key | Sysmon, ตรวจ persistence |
| 6. Command & Control | เครื่องติดต่อกลับ (HTTP, HTTPS, DNS) | proxy, DNS log, หา beacon |
| 7. Actions on Objectives | ขโมยข้อมูล, เข้ารหัสเรียกค่าไถ่, ลบ backup | DLP, เฝ้าข้อมูลขาออก, backup แยก |

**ข้อจำกัด:** เน้นการบุกจากภายนอกและ malware ไม่ครอบคลุม insider หรือการเคลื่อนที่ภายในละเอียดพอ

### เติมเต็มราย task

#### Task 2 · Recon แบบ passive และ active

| | Passive | Active |
|---|---|---|
| แตะระบบเป้าหมาย | ไม่ | ใช่ |
| ตัวอย่าง | OSINT, WHOIS, โซเชียล, เก็บอีเมล | สแกน port, ดึง banner |
| เราตรวจเจอ | แทบไม่ได้ | ได้จาก log |

#### Task 3 · คำที่ต้องแยกในขั้น Weaponization

- **Malware** — ซอฟต์แวร์ที่ออกแบบมาเพื่อทำอันตราย
- **Exploit** — โค้ดที่ใช้ประโยชน์จากช่องโหว่
- **Payload** — ส่วนที่ทำงานจริงหลังเข้าได้แล้ว

#### Task 6 · เทคนิคฝังตัวและพรางตัว

- ติดตั้ง backdoor หรือ web shell
- สร้าง service หรือ run key
- **Masquerading** — ตั้งชื่อไฟล์เลียนแบบของระบบ
- **Timestomping** — แก้เวลาของไฟล์ให้ดูเก่า ทำให้ timeline หลอก (เทียบกับ log อื่นเสมอ)

---

## 4.3 Unified Kill Chain

รวม Kill Chain กับ ATT&CK เป็น **18 ขั้น** แบ่ง 3 ช่วง และยอมให้ย้อนกลับหรือข้ามขั้นได้

| ช่วง | เป้าหมาย | ขั้น |
|---|---|---|
| **In** | เข้าให้ได้ | Reconnaissance, Weaponization, Delivery, Social Engineering, Exploitation, Persistence, Defense Evasion, Command & Control |
| **Through** | ขยายในเครือข่าย | Pivoting, Discovery, Privilege Escalation, Execution, Credential Access, Lateral Movement |
| **Out** | ทำตามเป้าหมาย | Collection, Exfiltration, Impact, Objectives |

### Threat Modelling
กระบวนการ: ระบุทรัพย์สินสำคัญ → ดูว่ามีจุดอ่อนอะไร → ใครจะโจมตีอย่างไร → วางมาตรการ

- **STRIDE** — Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege
- **DREAD** — ให้คะแนน Damage, Reproducibility, Exploitability, Affected users, Discoverability
- **CVSS** — คะแนนความรุนแรงของช่องโหว่

### เติมเต็มราย task

#### Task 2 · ที่มาของคำว่า kill chain

เป็นคำจากการทหาร หมายถึงลำดับขั้นของการโจมตีเป้าหมาย ในความปลอดภัยไซเบอร์ใช้อธิบายขั้นที่ผู้โจมตีต้องผ่าน ซึ่งเราตัดได้ทุกข้อต่อ

#### Task 4 · เทียบกับกรอบอื่น

| กรอบ | จุดเด่น |
|---|---|
| Cyber Kill Chain | 7 ขั้น เข้าใจง่าย เน้นการบุกจากนอก |
| ATT&CK | ละเอียดระดับเทคนิค ไม่บังคับลำดับ |
| Unified Kill Chain | 18 ขั้น ครอบคลุมทั้งภายนอกและภายใน ย้อนและข้ามขั้นได้ |

กรอบเหล่านี้ใช้เสริมกัน ไม่ได้แข่งกัน

#### Task 5 · ช่วง In ทีละขั้น

| ขั้น | ความหมาย |
|---|---|
| Reconnaissance | สำรวจเป้าหมาย |
| Weaponization | เตรียมเครื่องมือและโครงสร้างพื้นฐาน |
| Delivery | ส่งถึงเป้าหมาย |
| Social Engineering | หลอกคนให้ทำ |
| Exploitation | ใช้ช่องโหว่ให้โค้ดทำงาน |
| Persistence | ทำให้กลับเข้ามาได้ |
| Defense Evasion | หลบการตรวจจับ |
| Command & Control | สื่อสารกับเครื่องที่ยึด |

#### Task 6 · ช่วง Through ทีละขั้น

| ขั้น | ความหมาย |
|---|---|
| Pivoting | ใช้เครื่องที่ยึดเป็นสะพานไปโซนที่เข้าตรงไม่ได้ |
| Discovery | สำรวจผู้ใช้ เครื่อง สิทธิ์ |
| Privilege Escalation | ยกระดับสิทธิ์ |
| Execution | รันโค้ดบนเครื่องภายใน |
| Credential Access | ขโมยรหัสหรือ token |
| Lateral Movement | ย้ายไปเครื่องอื่น |

#### Task 7 · ช่วง Out ทีละขั้น

| ขั้น | ความหมาย |
|---|---|
| Collection | รวบรวมข้อมูลที่ต้องการ |
| Exfiltration | ส่งออกนอกองค์กร |
| Impact | ทำลาย เข้ารหัส หรือทำให้ใช้ไม่ได้ |
| Objectives | บรรลุเป้าหมายเชิงกลยุทธ์ เช่น เงินหรือการจารกรรม |

---

## 4.4 MITRE

### ATT&CK
ฐานความรู้พฤติกรรมผู้โจมตีจากเหตุการณ์จริง มีชุด Enterprise, Mobile, ICS

- **Tactic** = *ทำไป* เพื่ออะไร
- **Technique / Sub-technique** = *ทำอย่างไร*
- **Procedure** = การลงมือจริงของกลุ่มหนึ่ง

Tactics ฝั่ง Enterprise: Reconnaissance, Resource Development, Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact

> ATT&CK รุ่นใหม่ (v19, ปี 2026) แยก Defense Evasion ออกเป็น Stealth และ Defense Impairment เอกสารเก่าอาจยังใช้ชื่อเดิม ตรวจรุ่นล่าสุดที่ attack.mitre.org

### เทคนิคที่ L1 เจอบ่อย
| ID | ชื่อ |
|---|---|
| T1566 | Phishing |
| T1059.001 | PowerShell |
| T1110 | Brute Force |
| T1078 | Valid Accounts |
| T1053.005 | Scheduled Task |
| T1547.001 | Registry Run Keys / Startup Folder |
| T1003 | OS Credential Dumping |
| T1021.001 | Remote Desktop Protocol |
| T1505.003 | Web Shell |
| T1070.001 | Clear Windows Event Logs |

### การใช้งานจริง
- ใส่ technique ID ในกฎและรายงาน
- ใช้ **ATT&CK Navigator** ระบายสีดูว่าเราตรวจจับอะไรได้ เหลือช่องว่างตรงไหน
- **Threat intel:** ดูหน้า Groups ว่ากลุ่มที่เล็งอุตสาหกรรมเราใช้เทคนิคอะไร แล้วเรียงลำดับการป้องกัน

### โครงการอื่นของ MITRE
| โครงการ | ใช้ทำ |
|---|---|
| CAR | ตัวอย่าง analytics/คำค้นตรวจจับ อิง ATT&CK |
| D3FEND | ฐานความรู้มาตรการป้องกัน (Model, Harden, Detect, Isolate, Deceive, Evict, Restore) |
| Caldera | จำลองการโจมตีอัตโนมัติ |
| Engage | การวางกับดักและโต้ตอบผู้โจมตี |
| ATLAS | ภัยต่อระบบ AI |

### เติมเต็มราย task

#### Task 3 · ใครใช้ ATT&CK และใช้อย่างไร

| ผู้ใช้ | การใช้ |
|---|---|
| SOC analyst | ติดป้าย alert และเล่าเหตุการณ์เป็นภาษาเดียวกัน |
| Detection engineer | หาช่องว่างของกฎ |
| Incident responder | เดาขั้นถัดไปของผู้โจมตี |
| Threat intel | สรุปพฤติกรรมกลุ่ม |
| Red/Purple team | วางแผนจำลองการโจมตี |

ตัวอย่างการ map: "Word สั่งรัน PowerShell ดาวน์โหลดไฟล์" → T1566.001, T1204.002, T1059.001, T1105

#### Task 5 · รูปแบบของ analytic ใน CAR

แต่ละรายการระบุเทคนิคที่เกี่ยวข้อง สมมติฐานการตรวจจับ และตัวอย่างการใช้งานหลายแบบ เช่น pseudocode, คำค้น Splunk, EQL ให้เอาไปปรับชื่อฟิลด์ก่อนใช้จริง

#### Task 7 · Adversary emulation

**Emulation plan** คือแผนทีละขั้นสำหรับเลียนแบบกลุ่มผู้โจมตีกลุ่มหนึ่ง ใช้ทดสอบว่าเราตรวจจับได้จริงหรือไม่ รันเองหรือรันอัตโนมัติด้วย **Caldera** (ทำเฉพาะระบบที่ได้รับอนุญาต)

---

## 4.5 Summit (แบบฝึกหัดประยุกต์)

ฝึกใช้ Pyramid of Pain จริง: จำลองงาน purple team ที่ผู้โจมตีส่งตัวอย่าง malware มาเรื่อย ๆ และเราต้องสร้างกฎสกัด โดยแต่ละรอบต้องจับสิ่งที่อยู่สูงขึ้น

**วิธีคิด**
1. เปิดรายงานวิเคราะห์ตัวอย่างใน sandbox
2. ดูว่ามี indicator อะไร: hash → IP → domain → registry → pattern การสื่อสาร
3. เลือกเครื่องมือให้ตรง: hash blocklist, firewall rule, DNS filter, กฎ Sigma
4. ถ้าผู้โจมตีหลบได้ แปลว่ากฎอยู่ต่ำเกินไป ให้ขยับขึ้น
5. กฎระดับพฤติกรรม เช่น ช่วงเวลา beacon คงที่ หรือการปิดระบบป้องกันผ่าน registry หลบยากกว่า

---

## 4.6 Eviction (แบบฝึกหัดประยุกต์)

ฝึกใช้ ATT&CK Navigator ตามรอยกลุ่มผู้โจมตีหนึ่งกลุ่ม เพื่อตอบคำถามว่าเขาใช้เทคนิคใดในแต่ละ tactic

**วิธีคิด**
1. เปิด layer ของกลุ่มเป้าหมาย
2. ไล่ทีละคอลัมน์จากซ้าย (Reconnaissance) ไปขวา
3. คลิกเทคนิคดู sub-technique, data source และ mitigation
4. สรุปเป็นเส้นทางโจมตี แล้วเสนอจุดตัด (evict) ที่ได้ผลที่สุด

---

## ทบทวน

1. ทำไมการบล็อก hash อย่างเดียวไม่พอ
2. เครื่องติดต่อกลับ server ทุก 60 วินาที อยู่ขั้นใดของ Cyber Kill Chain
3. Tactic กับ Technique ต่างกันอย่างไร
4. Unified Kill Chain มีกี่ขั้น แบ่งกี่ช่วง

<details><summary>เฉลย</summary>

1. แก้ไฟล์แค่ 1 byte ค่า hash ก็เปลี่ยน
2. Command & Control
3. Tactic คือเป้าหมาย Technique คือวิธีการ
4. 18 ขั้น 3 ช่วง (In, Through, Out)

</details>
