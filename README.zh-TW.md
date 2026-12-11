# field-tested-skills

**我們自己每天在用的 AI 技能——規則來自真實翻車教訓，不是整理文件來的。**

[English](README.md) | 繁體中文

這個倉庫裡的每一支技能都要先過一道門檻：**我們自己真的常用、真的在正式環境解決過真問題。** 不收理論彙編，不收「最佳實務」改寫。規則會寫在這裡，是因為違反它曾經讓我們丟過 commit、用錯網站的數字下判斷、分潤整月掛零、或海報印錯價格。哪支技能不再好用，就拿掉。

## 10 秒安裝

```bash
npx skills add lalawgwg99/field-tested-skills
```

支援 Claude Code、Cursor（2.4+）、Muse、Codex、Gemini CLI。

沒裝 Node，或用對話版 AI？把技能連結貼進對話即可，例如：

```
https://raw.githubusercontent.com/lalawgwg99/field-tested-skills/main/skills/github-api-push/SKILL.md
```

## 內含技能

| 技能 | 做什麼 |
|---|---|
| [`paper-ui-minimal`](skills/paper-ui-minimal/SKILL.md) | 去 AI 味：最多 3 色、框只准輸入框／彈窗／表格、390px 一層 16px 邊距、觸控 ≥44px、重點數字 ≥40px 一頁一焦點 |
| [`solo-qa-gate`](skills/solo-qa-gate/SKILL.md) | 一人開發上線前 QA：預設值視同資料核實、逐筆比對不抽查、部署驗證不只看 200 |
| [`github-api-push`](skills/github-api-push/SKILL.md) | 沒 git 憑證時用 GitHub API 推送：base SHA 紀律、fetch/rebase 順序、附純標準庫腳本 |
| [`visual-pipeline`](skills/visual-pipeline/SKILL.md) | 圖片／影片產線：模型不畫字、兩段式海報、重抽上限 3 次自檢、FFmpeg 組裝＋量測 QA |
| [`cross-site-metrics-attribution`](skills/cross-site-metrics-attribution/SKILL.md) | 數字先綁站名／來源／期間再下結論，不拿別站的數據判這一站 |
| [`affiliate-link-verification`](skills/affiliate-link-verification/SKILL.md) | 分潤夥伴出款查核＋每條連結落地驗證，驗過才上線 |
| [`pasteable-delivery`](skills/pasteable-delivery/SKILL.md) | 給使用者能直接複製貼上的成品：在他的環境驗證、只貼改動處、交完就停 |
| [`drive-time-verification`](skills/drive-time-verification/SKILL.md) | 路線終點用鄉公所／主要聚落不用行政區中心，核實車程才報價 |
| [`video-character-lock`](skills/video-character-lock/SKILL.md) | **草稿，自用驗證中，尚未公開。** 沒有內建生影也能固定 AI 影片角色：角色表、人物描述逐字復用、抽幀自查 |

觸發範例——直接這樣說：

- 「這裡 git push 沒憑證，用 github-api-push 把這個 commit 推上去。」
- 「幫我做這台機器的海報，照 visual-pipeline，價格不准讓模型畫。」
- 「比較我三個站的流量，告訴我哪個該收掉，數字先綁好站名。」
- 「這頁面滿滿 AI 味，去 AI 味，拿掉卡片矩陣和漸層。」

## 不做的事

- 不是框架、元件庫或提示詞大全——是讓你的 AI 套用到自己專案的操作規則。
- 不收我們自己不用的技能。熱門但我們沒實戰傷疤的主題，不進倉庫。
- 不提供免費客製與安裝教學。Bug 回報請附重現步驟（見 issue 範本）。

## 來源

這些規則每天跑在一組正式網站上。設計規則是被真實使用者嫌「太多框」罵出來的；數據歸屬規則來自一次拿錯站數字下結論；推送技能來自被 `| tail` 吃掉的 commit。我們持續在用，正式環境教我們新東西時就更新。

MIT 授權。歡迎附重現步驟的 issue 與 PR。
