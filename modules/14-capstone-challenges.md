# โมดูล 14 — SOC Level 1 Capstone Challenges

รวมทุกทักษะสอบสวนเหตุการณ์เต็มสาย หน้านี้เป็น **คู่มือวิธีคิดและเครื่องมือ** ไม่มีเฉลย

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 14.1 | [Tempest](https://tryhackme.com/room/tempestincident) | medium | พรีเมียม |
| 14.2 | [Boogeyman 1](https://tryhackme.com/room/boogeyman1) | medium | พรีเมียม |
| 14.3 | [Boogeyman 2](https://tryhackme.com/room/boogeyman2) | medium | พรีเมียม |
| 14.4 | [Boogeyman 3](https://tryhackme.com/room/boogeyman3) | medium | พรีเมียม |

---

## ก่อนเริ่มทุกโจทย์

1. อ่านสถานการณ์ จด entity: ชื่อคน เครื่อง เวลา
2. ตรวจ hash ของหลักฐาน และทำงานบนสำเนา
3. ทำตาราง timeline

| เวลา (UTC) | เครื่อง | ผู้ใช้ | เหตุการณ์ | หลักฐาน | ATT&CK |
|---|---|---|---|---|---|

4. จด IOC แยกไว้
5. เจอ indicator ใหม่ ให้ค้นย้อนในทุกแหล่ง

---

## 14.1 Tempest — สายโจมตีเต็มบนเครื่องเดียว

หลักฐาน: log ของเครื่องและ packet capture

| ช่วง | หาอะไร |
|---|---|
| เอกสารอันตราย | ใครดาวน์โหลด ไฟล์ชื่ออะไร เปิดด้วยโปรแกรมใด process ลูกคืออะไร |
| Stage 2 | คำสั่งถอดรหัส, ไฟล์ที่ลง, persistence |
| Traffic | domain/IP, รูปแบบ URI, ข้อมูลที่ encode ใน request |
| Discovery | คำสั่งสำรวจที่ส่งผ่าน C2 |
| Privilege escalation | เครื่องมือที่ดึงมาเพิ่ม และสิทธิ์ที่ใช้ |
| Actions on objective | บัญชีใหม่, service, การเข้าถึงระยะไกล |

เครื่องมือ: EvtxECmd, Timeline Explorer, SysmonView, Wireshark, Zui (Brim)

### เติมเต็มราย task

#### Task 2 · พื้นฐานการวิเคราะห์ log ก่อนเริ่ม

ตั้งคำถามก่อนเปิดไฟล์ แล้วใช้ Sysmon เป็นแกน: 1 (process), 3 (network), 11 (file), 13 (registry), 22 (DNS) ผูกกันด้วย ProcessId/ParentProcessId และเวลา

#### Task 3 · เตรียมหลักฐานด้วยเครื่องมือ

```powershell
Get-FileHash .\* -Algorithm SHA256
.\EvtxECmd.exe -f .\sysmon.evtx --csv . --csvf sysmon.csv
```
เปิด CSV ด้วย Timeline Explorer กรองและจัดกลุ่มตาม Event ID ส่วน Event Viewer ใช้ดูราย event

---

## 14.2 Boogeyman 1 — อีเมล → เครื่อง → เครือข่าย

**Email**
- header: ผู้ส่ง, บริการที่ใช้ส่ง, DKIM
- ไฟล์แนบ (อาจมีรหัสผ่านในเนื้ออีเมล) ถ้าเป็น `.lnk` ให้อ่านคำสั่งที่ซ่อน
```bash
lnkparse file.lnk
```

**Endpoint (PowerShell log)**
```bash
cat powershell.json | jq -r '.ScriptBlockText // empty'
```
หาการดาวน์โหลดเครื่องมือ, ไฟล์ที่ถูกอ่าน, ช่องทางส่งออก (ชื่อฟิลด์ดูจากไฟล์จริง)

**Network**
```bash
tshark -r capture.pcapng -Y 'http.request.method == "POST"' -T fields -e ip.dst -e http.host
tshark -r capture.pcapng -Y 'dns.flags.response == 0' -T fields -e dns.qry.name
```
ถ้าข้อมูลถูกส่งออกทาง DNS: รวม subdomain ตามลำดับ → decode → ประกอบไฟล์คืน

### เติมเต็มราย task

#### Task 2 · คำสั่งพื้นฐานกับไฟล์อีเมล

```bash
cat dump.eml | less
grep -iE "^(From|To|Reply-To|Subject|Date|DKIM-Signature|List-Unsubscribe)" dump.eml
sed -n '<บรรทัดเริ่ม>,<บรรทัดจบ>p' dump.eml | base64 -d > attachment.bin
lnkparse shortcut.lnk
```

---

## 14.3 Boogeyman 2 — Spear phishing และ memory

หลักฐานแนวนี้: อีเมล เอกสารแนบ และ memory dump

**เอกสาร**
```bash
olevba document.doc
md5sum document.doc
```
ดูว่า macro ดาวน์โหลดอะไร บันทึกที่ไหน และรันด้วยอะไร

**Memory (Volatility 3)**
```bash
vol -f mem.raw windows.pstree
vol -f mem.raw windows.cmdline
vol -f mem.raw windows.netscan
vol -f mem.raw windows.filescan | grep -i <ชื่อไฟล์>
vol -f mem.raw windows.dumpfiles --pid <PID>
```
ไล่จาก process ของ Office ลงไปหาลูกหลาน → การเชื่อมต่อ C2 → persistence (เช่น scheduled task)

---

## 14.4 Boogeyman 3 — สอบสวนใน Elastic

ผู้โจมตีไปไกลกว่าเครื่องแรก: ต้องตาม lateral movement

1. เริ่มจากไฟล์ที่เหยื่อเปิด แล้วไล่ process ลูก
2. หา persistence
3. หา C2 (`event.code : 3`, `event.code : 22`)
4. หาการยกระดับสิทธิ์ (เช่น UAC bypass)
5. หาการดึง credential (เช่น เครื่องมือแนว Mimikatz, การเข้าถึง LSASS)
6. ตามบัญชีที่ได้ไปยังเครื่องอื่นและ domain controller (ระวัง DCSync)
7. หาการดาวน์โหลดหรือรัน ransomware

```
event.code : 1 and process.parent.command_line : *<ชื่อไฟล์>*
event.code : 4104 and powershell.file.script_block_text : (*Invoke* or *Download*)
```

---

## โครงรายงานสรุปหลังจบโจทย์

1. **สรุปสำหรับผู้บริหาร** — 3-4 ประโยค เกิดอะไร กระทบอะไร
2. **Timeline**
3. **เครื่องและบัญชีที่ได้รับผลกระทบ**
4. **IOC**
5. **การจับคู่ ATT&CK**
6. **การดำเนินการ:** กักกัน → กำจัด → กู้คืน
7. **ข้อเสนอแนะ:** กฎตรวจจับและจุดอ่อนที่ต้องแก้

ถ้าเขียนรายงานนี้ได้ครบจากหลักฐานด้วยตัวเอง แปลว่าพร้อมทำงาน SOC L1 แล้ว
