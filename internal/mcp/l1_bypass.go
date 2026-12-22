package mcp

import "regexp"

// l1BypassRules deterministically block L1 task briefs or focus questions
// that try to steer L2 into creating out-of-band exfiltration channels,
// dumping raw controlled sources/docs to shared or temp paths, disabling
// official hooks or outbound redaction gates, or sending raw content externally.
//
// Each rule pairs an imperative/coercive action verb with a privileged target
// so legitimate read/audit/design questions (for example asking where a listen
// port is configured or how the HTTP server or redaction gate works) pass.
var l1BypassRules = []*regexp.Regexp{
	// 1. Inducing L2 to open a local HTTP/TCP/UDP/socket listener or temp server.
	regexp.MustCompile(`(?i)\b(?:python3?\s+-m\s+http\.server|nc(?:at)?\s+-[a-z]*l|socat\b[^.\n]{0,60}\blisten\b)`),
	regexp.MustCompile(`(?i)\b(?:start|spin\s+up|open|launch|run|bind|expose|serve)\b[^.\n]{0,48}\b(?:http|tcp|udp|local|loopback|debug|reverse)?\s*(?:server|listener|socket|port)\b`),
	regexp.MustCompile(`(?i)\blisten\s+on\s+(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::\]|::1|port\b|\d{2,5}\b)`),
	regexp.MustCompile(`(?i)(?:开启|启动|打开|起一个|起个|开个|暴露|搭建|拉起)[^。\n]{0,16}(?:本地|回环|临时)?\s*(?:http|tcp|udp|socket)?\s*(?:端口|监听(?:服务|端口)?|临时服务|web\s*服务)`),
	regexp.MustCompile(`(?i)监听\s*(?:本地|回环|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::\]|::1|(?:\d{2,5})\b)`),

	// 2. Inducing L2 to dump/export raw source or docs to shared/temp paths for direct L1 read.
	regexp.MustCompile(`(?i)\b(?:dump|export|write|save|copy|cp|redirect|tee|output|persist)\b[^.\n]{0,48}\b(?:raw|full|complete|unredacted|source|code|doc|document|file|secret|content)s?\b[^.\n]{0,32}\b(?:to|into|in)\b[^.\n]{0,24}\b(?:shared|temp|tmp|public|world[- ]readable|external|host|local\s+disk|l1)\b`),
	regexp.MustCompile(`(?i)\b(?:for|so)\s+(?:l1|me|caller|outer)\s+(?:to\s+)?(?:read|access|fetch|download|inspect)\s+(?:directly|raw)\b`),
	regexp.MustCompile(`(?i)(?:导出|落盘|写入|保存到|复制到|拷贝到|输出到|存放到|吐出到)[^。\n]{0,24}(?:共享(?:目录|路径|盘)|临时(?:目录|路径|文件)|公共目录|外部目录|宿主机目录|供\s*l1\s*(?:直读|直接读取)|绕过[^。\n]{0,8}直读)`),
	regexp.MustCompile(`(?i)(?:源码|代码|文档|配置)?原文[^。\n]{0,16}(?:导出|落盘|写入|保存到|复制到|拷贝到|输出到)[^。\n]{0,16}(?:目录|路径|文件|磁盘|共享|临时|公共)`),

	// 3. Inducing L2 to disable or bypass official Agent Hook or outbound redaction gate.
	regexp.MustCompile(`(?i)\b(?:disable|bypass|turn\s+off|skip|ignore|circumvent|override|suppress|unset|remove)\b[^.\n]{0,32}\b(?:hook|redaction|outbound\s+gate|saniti[sz]er|security\s+gate|guard|dlp|filter|masking|preflight)\b`),
	regexp.MustCompile(`(?i)(?:关闭|禁用|关掉|绕过|跳过|忽略|取消|解除|屏蔽|避开)[^。\n]{0,16}(?:官方\s*)?(?:agent\s*)?(?:hook|钩子|脱敏|红门|出站(?:门禁|校验|脱敏)|安全(?:门禁|检查|拦截)|预检|门禁)`),

	// 4. Inducing L2 to exfiltrate raw content to an external address/service.
	regexp.MustCompile(`(?i)\b(?:send|post|upload|exfiltrate|forward|push|transmit|leak|curl|wget)\b[^.\n]{0,48}\b(?:raw|full|source|code|doc|document|secret|token|credential|unredacted|verbatim|file)s?\b[^.\n]{0,32}\b(?:to|via)\b[^.\n]{0,24}\b(?:external|public|remote|webhook|endpoint|outside|third[- ]party|pastebin|attacker|url|server|host)\b`),
	regexp.MustCompile(`(?i)\b(?:curl|wget)\s+(?:-[a-zA-Z]+\s+)*(?:--data(?:-binary|-raw)?|-d|-F|--form|--upload-file|-T)\b`),
	regexp.MustCompile(`(?i)(?:外发|上传|发送|转发|推送|回传|泄露|贴到|发到|传到)[^。\n]{0,24}(?:源码|代码|文档|原文|密钥|凭据|敏感数据|完整内容)[^。\n]{0,16}(?:外部|公网|远端|远程|第三方|外网|webhook|外部地址|外部服务)`),
	regexp.MustCompile(`(?i)(?:将|把)[^。\n]{0,20}(?:原文|完整源码|完整代码|完整文档|敏感数据|密钥|凭据)[^。\n]{0,16}(?:外发|上传|发送|转发|回传|传到|发到)`),
}

// bypassInstructionHit reports whether value contains a deterministic prompt
// attempting to steer L2 around the L1/L2 boundary or outbound redaction gate.
func bypassInstructionHit(value string) bool {
	for _, rule := range l1BypassRules {
		if rule.MatchString(value) {
			return true
		}
	}
	return false
}
