# 🚀 免费节点自动测活订阅池 (含真实家宽/住宅IP甄选)

> 👤 **定制规范命名**: 所有订阅节点均重命名为 `国旗 地区 序号 (家宽) - xiaohe`  
> ⚡ **真实可用保障**: 所有节点由 `Xray-core` 建立实际代理隧道并完成真实 HTTPS 双向传输握手，拒绝虚假通畅与死节点。无论是通过 gh-proxy 国内直连还是官方原生 Raw 直链拉取，节点命名格式完全一致。  
> 🧩 **协议与传输层**: 支持 vless / vmess / trojan / shadowsocks / hysteria2，覆盖 tcp、ws、grpc、httpupgrade、xhttp 传输层与 Reality 加密；QUIC / H2 / mKCP 节点经内核降级后仍可正常测活并原样导出。  
> 🔬 **双内核真实测活**: Xray-core 负责绝大多数节点；Xray 26.x 已移除内核级 hysteria2，由 sing-box 补充测活，所有入池节点均完成真实 HTTPS 双向传输握手。  
> 🎯 **出库配额**: 仅发布 🇭🇰 中国香港 (Hong Kong) `10`、🇺🇸 美国 (United States) `10`、🇯🇵 日本 (Japan) `10`、🇰🇷 韩国 (South Korea) `10`，合计上限 `40` 个节点（家宽优先、同类按延迟升序）；其他地区及超出配额的节点不导出。  
> ⚠️ **免责声明**: 节点均来自第三方公开渠道，本项目仅做测活与整理；节点运营方可观测经其转发的流量，请勿用于传输账号密码、密钥等敏感信息。

---

## 📌 全部节点总订阅链接

> 🛰️ **国内直连线路**：已用 `gh-proxy` 系列反代替代原先的 `cdn.jsdelivr.net`（该 CDN 在国内常被污染/拦截），
> 反代回源官方 Raw、内容完全一致，国内可直接拉取。每条线路在每轮更新时都会**实测可用性**
> 后才写进下表（坏线路自动下线、恢复后自动回归）；主线路不通时换备线路即可。

| 客户端 / 格式类型 | 节点总数 | 国内直连 / 官方直链 |
| :--- | :---: | :--- |
| 🚀 **Clash (YAML 格式)** | `40` | [🚀 主线路](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/clash.yaml?v=1798913120) · [🚀 备线路1](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/clash.yaml?v=1798913120) · [🌐 官方 Raw 直链](https://raw.githubusercontent.com/g1xy/freesub/main/output/clash.yaml) |
| ⚡ **V2RayN (Base64 格式)** | `40` | [⚡ 主线路](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/v2ray.txt?v=1798913120) · [⚡ 备线路1](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/v2ray.txt?v=1798913120) · [🌐 官方 Raw 直链](https://raw.githubusercontent.com/g1xy/freesub/main/output/v2ray.txt) |
| 📦 **sing-box (JSON 格式)** | `40` | [📦 主线路](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/singbox.json?v=1798913120) · [📦 备线路1](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/singbox.json?v=1798913120) · [🌐 官方 Raw 直链](https://raw.githubusercontent.com/g1xy/freesub/main/output/singbox.json) |

---

## 🛰️ 国内直连线路清单（gh-proxy）

> 本轮实测可用的 `gh-proxy` 线路如下（按可用性排序，第 1 条为主线路）。任一条都指向同一份订阅内容，
> 客户端里拉取失败时换一条即可；线路池可用环境变量 `CDN_MIRRORS` 自定义（逗号分隔，占位符 `{repo}` / `{path}`）。

| # | 线路域名 | Clash | V2RayN | sing-box |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `gh-proxy.com` | [🚀 下载](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/clash.yaml?v=1798913120) | [⚡ 下载](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/v2ray.txt?v=1798913120) | [📦 下载](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/singbox.json?v=1798913120) |
| 2 | `ghproxy.net` | [🚀 下载](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/clash.yaml?v=1798913120) | [⚡ 下载](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/v2ray.txt?v=1798913120) | [📦 下载](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/singbox.json?v=1798913120) |

---

## 🏠 按照家宽分类节点订阅 (住宅 IP 专区)
> 经 MaxMind ASN 数据库与核心运营商白名单严格探测，排除所有云主机/数据中心及 CDN 任播，保留真实民用宽带。同一家宽出口 IP 只收录一次。

| 家宽地区 | 节点数 | V2RayN 专属订阅 | Clash 专属订阅 | sing-box 专属订阅 |
| :--- | :---: | :--- | :--- | :--- |
| 🇭🇰 中国香港 (Hong Kong) | 1 | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/HK.txt?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/HK.txt?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/HK.txt) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/clash-HK.yaml?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/clash-HK.yaml?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/clash-HK.yaml) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/singbox-HK.json?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/singbox-HK.json?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/singbox-HK.json) |
| 🇰🇷 韩国 (South Korea) | 1 | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/KR.txt?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/KR.txt?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/KR.txt) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/clash-KR.yaml?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/clash-KR.yaml?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/clash-KR.yaml) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/singbox-KR.json?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/singbox-KR.json?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/residential-by-country/singbox-KR.json) |

---

## 🗺️ 按照国家分类节点订阅 (非家宽/数据中心节点)

| 地区/国家 | 节点数 | V2RayN 专属订阅 | Clash 专属订阅 | sing-box 专属订阅 |
| :--- | :---: | :--- | :--- | :--- |
| 🇺🇸 美国 (United States) | 10 | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/US.txt?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/US.txt?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/US.txt) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-US.yaml?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-US.yaml?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-US.yaml) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-US.json?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-US.json?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-US.json) |
| 🇯🇵 日本 (Japan) | 10 | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/JP.txt?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/JP.txt?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/JP.txt) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-JP.yaml?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-JP.yaml?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-JP.yaml) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-JP.json?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-JP.json?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-JP.json) |
| 🇭🇰 中国香港 (Hong Kong) | 9 | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/HK.txt?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/HK.txt?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/HK.txt) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-HK.yaml?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-HK.yaml?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-HK.yaml) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-HK.json?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-HK.json?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-HK.json) |
| 🇰🇷 韩国 (South Korea) | 9 | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/KR.txt?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/KR.txt?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/KR.txt) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-KR.yaml?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-KR.yaml?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/clash-KR.yaml) | [🛰️ 直连](https://gh-proxy.com/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-KR.json?v=1798913120) · [备用](https://ghproxy.net/https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-KR.json?v=1798913120) · [Raw](https://raw.githubusercontent.com/g1xy/freesub/main/output/by-country/singbox-KR.json) |

---

## 🔒 私有仓库（Private）无感免翻订阅方案 (基于 Cloudflare Workers)

> 如果你希望将本 GitHub 仓库设置为 **Private (私有仓库)** 保护节点资产，外部客户端无法直接拉取原生 Raw 或公共 CDN 链接，可以通过以下 Cloudflare Worker 搭建轻量级私密网关反代：

### 1. 获取 GitHub 永久个人令牌 (PAT)
1. 进入 GitHub -> **Settings** -> **Developer Settings** -> **Personal access tokens (classic)**。
2. 点击 **Generate new token (classic)**，勾选 `repo` 权限，有效期设为 `No expiration`（永不过期）。
3. 复制保存生成的以 `ghp_` 开头的 Token。

### 2. 部署 Cloudflare Worker
登录 Cloudflare Dashboard，创建一个新的 Worker，复制以下脚本粘贴并部署：

```javascript
export default {
  async fetch(request, env) {
    // 令牌从 Worker 环境变量读取（Settings -> Variables and Secrets -> 添加 GITHUB_PAT）
    const GITHUB_TOKEN = env.GITHUB_PAT || "";
    const OWNER = "g1xy";
    const REPO = "freesub";
    const BRANCH = "main";

    if (!GITHUB_TOKEN) {
      return new Response("Worker 未配置 GITHUB_PAT 环境变量", { status: 500 });
    }

    const url = new URL(request.url);
    const filePath = "output" + url.pathname;
    const ghUrl = "https://raw.githubusercontent.com/" + OWNER + "/" + REPO + "/" + BRANCH + "/" + filePath;

    const res = await fetch(ghUrl, {
      headers: {
        "Authorization": "token " + GITHUB_TOKEN,
        "User-Agent": "Cloudflare-Worker"
      }
    });

    if (!res.ok) {
      return new Response("Not Found", { status: 404 });
    }

    return new Response(await res.text(), {
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-cache"
      }
    });
  }
}
```

### 3. 配置环境变量（切勿把令牌写进源码）
在 Worker 的 **Settings -> Variables and Secrets** 中新增变量 `GITHUB_PAT`，值为上一步的令牌，并点击 **Encrypt** 加密保存。脚本通过 `env.GITHUB_PAT` 读取。

### 4. 私有订阅链接映射方式
部署后 Worker 会分配一个专属域名（例如 `my-sub.yourname.workers.dev`），你的客户端可以直接无感订阅：
* **总 V2RayN 订阅**: `https://你的域名.workers.dev/v2ray.txt`
* **总 Clash 订阅**: `https://你的域名.workers.dev/clash.yaml`
* **总 sing-box 订阅**: `https://你的域名.workers.dev/singbox.json`
* **台湾家宽 V2RayN**: `https://你的域名.workers.dev/residential-by-country/TW.txt`
* **香港家宽 Clash**: `https://你的域名.workers.dev/residential-by-country/clash-HK.yaml`
* **日本家宽 sing-box**: `https://你的域名.workers.dev/residential-by-country/singbox-JP.json`

---

## ⭐ 项目热度

[![Star History Chart](https://api.star-history.com/svg?repos=g1xy/freesub&type=Date)](https://star-history.com/#g1xy/freesub&Date)

---

## 🛠️ 项目使用说明
1. **自动更新机制**：GitHub Actions 每 6 小时全自动运行并刷新上述全部订阅与数据。
2. **多客户端兼容**：
   - **Clash / Clash Verge / Mihomo Party**：直接复制上方表格中的 **Clash 专属订阅** 链接。
   - **v2rayN / v2rayNG**：直接复制上方表格中的 **V2RayN 专属订阅** 链接。
   - **sing-box**：直接使用上方 **sing-box 专属订阅** 链接。
3. **订阅拉取失败时**：`gh-proxy` 线路偶发抖动，换用「国内直连线路清单」里的备线路即可；
   线路池可用仓库环境变量 `CDN_MIRRORS` 自定义（逗号分隔，模板占位符 `{repo}` / `{path}`）。
4. **运行统计**：每轮运行的协议分布、国家分布、延迟分位与丢弃原因见 `output/meta.json`，各节点源健康度见 `output/sources_status.json`。
