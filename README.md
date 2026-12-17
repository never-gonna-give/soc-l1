# บทเรียน SOC Level 1 (ภาษาไทย)

สรุปบทเรียนตามลำดับหัวข้อของ [TryHackMe — SOC Level 1](https://tryhackme.com/path/outline/soclevel1) ครบ **14 โมดูล 65 ห้อง**

> - เนื้อหาเรียบเรียงขึ้นใหม่เพื่อใช้ทบทวน ไม่ใช่สำเนาข้อความจาก TryHackMe และไม่มีคำตอบหรือ flag ของห้องใด
> - ไม่ใช่ผลงานทางการและไม่เกี่ยวข้องกับ TryHackMe
> - เวลาเรียนให้ทำ lab ในเว็บจริงควบคู่กัน ห้องพรีเมียมต้องสมัครสมาชิก
> - ตัวอย่าง IP, ชื่อผู้ใช้ และเหตุการณ์ในบทเรียนเป็นข้อมูลสมมติ

## สารบัญ

| # | โมดูล | ห้อง | เนื้อหาหลัก |
|---|---|---|---|
| 1 | [Blue Team Introduction](modules/01-blue-team-introduction.md) | 4 | SOC, บทบาท, การโจมตีคนและระบบ |
| 2 | [SOC Team Internals](modules/02-soc-team-internals.md) | 4 | Triage, รายงาน, workbook, ตัวชี้วัด |
| 3 | [Core SOC Solutions](modules/03-core-soc-solutions.md) | 5 | EDR, SIEM, Splunk, Elastic, SOAR |
| 4 | [Cyber Defence Frameworks](modules/04-cyber-defence-frameworks.md) | 6 | Pyramid of Pain, Kill Chain, MITRE |
| 5 | [Phishing Analysis](modules/05-phishing-analysis.md) | 6 | Email header, เครื่องมือ, SPF/DKIM/DMARC |
| 6 | [Network Traffic Analysis](modules/06-network-traffic-analysis.md) | 5 | Wireshark, NetworkMiner |
| 7 | [Network Security Monitoring](modules/07-network-security-monitoring.md) | 6 | Scan, exfiltration, MITM, Snort |
| 8 | [Web Security Monitoring](modules/08-web-security-monitoring.md) | 4 | Web attack, web shell, DDoS |
| 9 | [Windows Security Monitoring](modules/09-windows-security-monitoring.md) | 4 | Event ID, Sysmon, threat detection |
| 10 | [Linux Security Monitoring](modules/10-linux-security-monitoring.md) | 4 | auth.log, auditd, threat detection |
| 11 | [Malware Concepts for SOC](modules/11-malware-concepts.md) | 4 | ชนิด malware, วิเคราะห์, LOTL |
| 12 | [Threat Analysis Tools](modules/12-threat-analysis-tools.md) | 4 | CTI, hash, IP, domain |
| 13 | [SIEM Triage for SOC](modules/13-siem-triage.md) | 5 | สอบสวนด้วย Splunk และ Elastic |
| 14 | [Capstone Challenges](modules/14-capstone-challenges.md) | 4 | สอบสวนเหตุการณ์เต็มสาย |

**สรุปสำหรับเปิดดูเร็ว:** [cheatsheet.md](cheatsheet.md)

**ความครอบคลุมราย task (405 task):** [coverage.md](coverage.md)

## วิธีเรียนที่แนะนำ

1. อ่านบทของห้องนั้นหนึ่งรอบ
2. เข้าไปทำห้องจริงบน TryHackMe
3. จดสิ่งที่ลองแล้วต่างจากบทเรียนลงในโน้ตของตัวเอง
4. ตอบคำถามทบทวนท้ายบทโดยไม่เปิดเฉลย
5. จบโมดูล 4, 7 และ 10 ให้ย้อนทวน Event ID และตัวกรองใน cheatsheet

## ความคืบหน้า

- [ ] 1 Blue Team Introduction
- [ ] 2 SOC Team Internals
- [ ] 3 Core SOC Solutions
- [ ] 4 Cyber Defence Frameworks
- [ ] 5 Phishing Analysis
- [ ] 6 Network Traffic Analysis
- [ ] 7 Network Security Monitoring
- [ ] 8 Web Security Monitoring
- [ ] 9 Windows Security Monitoring
- [ ] 10 Linux Security Monitoring
- [ ] 11 Malware Concepts for SOC
- [ ] 12 Threat Analysis Tools
- [ ] 13 SIEM Triage for SOC
- [ ] 14 Capstone Challenges

รายชื่อห้องอ้างอิง ณ เดือนธันวาคม 2026 TryHackMe อาจปรับเปลี่ยนภายหลัง
