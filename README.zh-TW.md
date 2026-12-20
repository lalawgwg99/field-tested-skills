# field-tested-skills

**一人開發＋AI 產出的 5 支實戰防呆技能——Push / QA / UI / Visual / Safety。**

[English](README.md) | 繁體中文

![Paper UI 對比：AI 預設卡片頁 vs. paper-ui-minimal](assets/paper-ui-before-after.png)

*同一個計算機頁面，390px。左：AI 預設產出——紫色漸層、卡片矩陣、捏造的信任徽章。右：套用 [`paper-ui-minimal`](skills/paper-ui-minimal/SKILL.md) 後——一個焦點數字、用行不用卡、框只出現在輸入的地方。*

這個倉庫裡的每一支技能都要先過一道門檻：**我們自己真的常用、真的在正式環境解決過真問題。** 不收理論彙編，不收「最佳實務」改寫。規則會寫在這裡，是因為違反它曾經讓我們丟過 commit、修好的功能根本沒上正式站、或海報印錯價格。哪支技能不再好用，就拿掉——這個倉庫曾從 8 支縮編成 4 支，就是這個原因——第 5 支是掃完自家已安裝技能、抓到真問題後才加進來的。

## 10 秒安裝

```bash
npx skills add lalawgwg99/field-tested-skills
```

支援 Claude Code、Cursor（2.4+）、Muse、Codex、Gemini CLI。

沒裝 Node，或用對話版 AI？把技能連結貼進對話即可，例如：

```
https://raw.githubusercontent.com/lalawgwg99/field-tested-skills/main/skills/github-api-push/SKILL.md
```

## 五支技能

| 技能 | 做什麼 |
|---|---|
| [`github-api-push`](skills/github-api-push/SKILL.md) | **Push。** 沒 git 憑證時用 GitHub API 推送：base SHA 紀律、fetch/rebase 順序、`\| tail` 陷阱、附純標準庫腳本 |
| [`solo-qa-gate`](skills/solo-qa-gate/SKILL.md) | **QA。** 上線前閘門：build 雜湊驗證、HTTP 200≠已部署、Silent No-Op 編輯、逐筆比對不抽查、390px＋iOS Safari 檢查 |
| [`paper-ui-minimal`](skills/paper-ui-minimal/SKILL.md) | **UI。** 去 AI 味：最多 3 色、框只准輸入框／彈窗／表格、390px 一層 16px 邊距、觸控 ≥44px、重點數字 ≥40px 一頁一焦點 |
| [`visual-pipeline`](skills/visual-pipeline/SKILL.md) | **Visual。** 圖片／影片產線：模型不畫字、價格、型號——兩段式海報實字排版、重抽上限 3 次自檢、FFmpeg 組裝＋量測 QA |
| [`skill-safety-audit`](skills/skill-safety-audit/SKILL.md) | **Safety。** 安裝前審技能：來源分級、死連結停手、禁止自動替代、版本＋hash 鎖定、安裝前 diff、自動燈號閘門 v3（`skill_check.py`：貼連結自動審；綠＝未命中已知 pattern 且審查完整、裝 commit pin 的已審副本，黃講風險、紅停手；fail-closed、seen≠approved registry、bwrap 沙箱試跑＋隨機假誘餌金鑰，更新新增能力自動升級燈號）＋唯讀掃描腳本（純標準庫） |

觸發範例——直接這樣說：

- 「這裡 git push 沒憑證，用 github-api-push 把這個 commit 推上去。」
- 「部署前跑 solo QA gate，證明正式站真的在跑新版。」
- 「這頁面滿滿 AI 味，拿掉卡片矩陣和漸層。」
- 「幫我做這台機器的海報，照 visual-pipeline，價格不准讓模型畫。」
- 「安裝前先審這支技能，鎖版本和 hash，連結死了就停——不准自動找替代品。」

## 姊妹專案

[**seo-audit-skill**](https://github.com/lalawgwg99/seo-audit-skill)——同作者的 SEO 審查技能：確定性五維評分引擎、證據分級檢查、免費網頁檢測、產出 AI 能直接照做的修復計畫。它帶引擎不只是規則，所以獨立成倉。

## 不做的事

- 不是框架、元件庫或提示詞大全——是讓你的 AI 套用到自己專案的操作規則。
- 不收我們自己不用的技能。熱門但我們沒實戰傷疤的主題，不進倉庫。
- 不提供免費客製與安裝教學。Bug 回報請附重現步驟（見 issue 範本）。

## 來源

這些規則每天跑在一組正式網站上。設計規則是被真實使用者嫌「太多框」罵出來的；推送技能來自被 `| tail` 吃掉的 commit；QA 閘門來自一次「驗證通過」卻整天在跑舊版的部署。我們持續在用這五支，正式環境教我們新東西時就更新。安全審查是掃完自家 50 支已安裝技能才進來的：高 1／中 40／低 8／無命中 1——多數是沒鎖版本，外加在原本信任的技能裡真的抓到 `npx …@latest` 自動執行指示。

MIT 授權。歡迎附重現步驟的 issue 與 PR。
