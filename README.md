# sing-box-config-template
**Server服务端配置:** 
 - hy2 template
 - Tailscale DERP 
 - ACME证书（域名在CF配置示例）

**Client客户端配置** hy2 template
 1. sing-box 1.14
     -  国内realip，国外Fake ip （fakeipfilter）
     -  小众域名精准分流
     -  增加meta规则集（muse ai，facebook，whatsapp，instagram，facebook）
     -  ipv4&v6(自动判断v6规则，没有V6自动拦截）
     -  Ad block（广告拦截）
     -  Webrtc leak protect（webrtc拦截防止ip泄漏）
     -  tailscale ( if you don't need , delect the DNS/route rule / endpoint config)
     -  Sing-box api & clash api
   
 2. sing-box 1.15 direct
     -  国内realip，国外Fake ip （fakeipfilter）
     -  小众域名精准分流
     -  增加meta规则集（muse ai，facebook，whatsapp，instagram，facebook）
     -  ipv4&v6(自动判断v6规则，没有V6自动拦截）
     -  Ad block（广告拦截）
     -  Webrtc leak protect（webrtc拦截防止ip泄漏）
     -  tailscale(on demand)
     -  Sing-box api & clash api
   
 3. sing-box 1.15 bridge ( for mac/linux/root android) iPhone support only when jail break
     -  国内realip，国外Fake ip （fakeipfilter）
     -  小众域名精准分流
     -  增加meta规则集（muse ai，facebook，whatsapp，instagram，facebook）
     -  ipv4&v6(自动判断v6规则，没有V6自动拦截）
     -  Ad block（广告拦截）
     -  Webrtc leak protect（webrtc拦截防止ip泄漏）
     -  tailscale (on demand)
     -  Sing-box api & clash api
   
 4. sing-box 1.15 mac mini side router 
     -  国内realip，国外Fake ip （fakeipfilter）
     -  小众域名精准分流
     -  增加meta规则集（muse ai，facebook，whatsapp，instagram，facebook）
     -  ipv4&v6(自动判断v6规则，没有V6自动拦截）
     -  Ad block（广告拦截）
     -  Webrtc leak protect（webrtc拦截防止ip泄漏）
     -  tailscale (on demand)
     -  Bridge on pre-match
     -  Sing-box api & clash api
       
 5. sing-box 1.15 linux (auto-redirect)
     -  国内realip，国外Fake ip （fakeipfilter）
     -  小众域名精准分流
     -  增加meta规则集（muse ai，facebook，whatsapp，instagram，facebook）
     -  ipv4&v6(自动判断v6规则，没有V6自动拦截）
     -  Ad block（广告拦截）
     -  Webrtc leak protect（webrtc拦截防止ip泄漏）
     -  tailscale (on demand)
     -  Bridge on pre-match
     -  Sing-box api & clash api

## Verify WebRTC leak protection（验证 WebRTC 防泄漏是否生效）

After connecting, open a WebRTC leak test in the browser and confirm that no ICE candidate shows your real public IP（连接后用浏览器做一次 WebRTC 泄漏测试，确认 ICE 候选中没有出现真实公网 IP）:

- [BrowserLeaks WebRTC](https://browserleaks.com/webrtc) - shows every ICE candidate the browser exposes.
- [VPN Leak Guard](https://chromewebstore.google.com/detail/dlpikagegmmcphbaalmcedldgpnononn?utm_source=github&utm_medium=sing-box-config-template) - Chrome extension that runs the WebRTC, DNS and IP checks from the toolbar and can block WebRTC non-proxied UDP in Chrome. Free test, optional paid tier.
