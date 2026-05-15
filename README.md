# AD_evtx_tool
Windows AD 事件日誌分析工具，專為 CTF / 資安SOC設計


## 這是什麼

一個有 GUI 介面的 `.evtx` 日誌分析工具，主要用來分析 **Active Directory 相關攻擊**，像是：

- AsREP Roasting / Kerberoasting
- Pass-the-Hash / Brute Force
- 帳號操作、橫向移動、權限提升
- 日誌清除偵測 等等

---

## 安裝

```bash
# 建議用 venv + 繼承系統 PyQt5
sudo apt install python3-pyqt5 -y
python3 -m venv venv --system-site-packages
source venv/bin/activate
pip install python-evtx lxml
```

---

## 使用方式

```bash
python3 evtx_analyzer.py
```

開啟後直接點選 `.evtx` 檔案即可開始分析

---

## 主要功能

| 功能 | 說明 |
|------|------|
| 攻擊 Preset | 14 種 AD 攻擊一鍵篩選 |
| 命令列模式 | 底部輸入框支援快速指令 |
| 事件 Tag | 自訂顏色標籤（IOC / FP / Attack…） |
| 分析筆記 | 每筆事件可附加文字備註 |
| 進階篩選 | 依 User / IP / 加密方式 / Logon Type 等篩選 |
| 頻率分析 | ASCII bar chart 顯示各 EID 出現次數 |
| 匯出 | CSV / JSON 含完整 metadata |

### 常用指令

```
eid 4768            只看 Kerberos TGT 請求
preset asrep        AsREP Roasting 模式
preauth 0           找 Pre-Auth 被停用的帳號
filter user admin   篩選特定使用者
logon 3             只看 Network Logon
sev high            只看高風險事件
clear               重置所有篩選
help                顯示完整指令說明
```

---

## 常見 AD 攻擊對應 EventID

| 攻擊手法 | EventID |
|---------|---------|
| AsREP Roasting | 4768 (PreAuthType=0) |
| Kerberoasting | 4769 |
| Pass-the-Hash | 4624 / 4776 |
| 帳號鎖定 | 4740 |
| 日誌清除 | 1102 |

---

## 聲明

本工具由 **Vibe Coding**（AI 輔助開發）製作，主要拿來自己做 HTB / CTF AD 題練習用。

歡迎 fork 自用與魔改此工具 🙏

