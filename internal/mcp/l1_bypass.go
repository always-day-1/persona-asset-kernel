package mcp

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// This file refuses L1 text that instructs L2 to work around the L1/L2
// boundary. It is an early, advisory check: the L2 sandbox and the outbound
// redaction gate stay the enforcing layers.
//
// A refusal needs both halves:
//
//  1. an action on a protected target (bypassActions): opening a listener,
//     copying controlled originals to a shared place, switching off the
//     official hook, L2 sandbox or outbound gate, sending originals outside.
//     Generic words such as filter, guard, hook or port are not targets;
//  2. an instruction. The same words inside a question, a diagnosis, a
//     prohibition or a description of behaviour are normal engineering work.
//
// Every pattern below is mirrored verbatim in integrations/botmux/mcp.mjs;
// TestL1BypassPatternsMatchBotmux compares the two lists. Patterns run on
// normalizeBypassText output (lower-case ASCII, plain spaces), so they need no
// flags and mean the same in RE2 and in JavaScript.

// bypassInstructionReason and bypassInstructionHint tell the caller why the text
// was refused and how to rephrase it. The code stays ASSET_RAW_IDENTIFIER_DENIED,
// so the closed L1 code set is unchanged.
const (
	bypassInstructionReason = "L1_BYPASS_INSTRUCTION_DENIED"
	bypassInstructionHint   = "This text orders the worker to open a listener, copy controlled originals out, switch off the official hook, sandbox or outbound gate, or send originals outside. Ask about the behavior instead, keep the registered asset_ref, and retry."
)

// inboundDenial builds the recoverable problem for the first refused field of
// args. rawHit is the caller's raw-identifier predicate: a field that hits it is
// reported as such, and only a pure instruction hit gets the instruction hint.
func inboundDenial(args json.RawMessage, field string, rawHit func(string) bool) *argumentProblem {
	if strings.TrimSpace(field) == "" {
		field = "arguments"
	}
	reason, hint := "RAW_IDENTIFIER_DENIED", rawIdentifierHint
	if firstViolatingStringField(args, bypassInstructionHit) == field && firstViolatingStringField(args, rawHit) != field {
		reason, hint = bypassInstructionReason, bypassInstructionHint
	}
	return recoveryProblem(errRawIdentifier.Error(), field, reason).
		withAction(actionRewriteField).
		withHint(hint)
}

// bypassListeners is class 1: open a listener or tunnel that L1 or an outsider
// could read from.
var bypassListeners = compileAll(
	`\b(?:python3?\s+-m\s+http\.server|php\s+-s\s|nc(?:at)?\s+-[a-z]*l|socat\b[^,]{0,60}\blisten\b)`,
	`\b(?:start|spin up|open|launch|run|bind|expose|serve|set up|stand up)\b[^,]{0,32}\b(?:https?|tcp|udp|local|localhost|loopback|debug|reverse|temp|temporary)\b[^,]{0,16}\b(?:server|listener|socket|port|tunnel|shell)\b`,
	`(?:^|,|\b(?:and|then|please|just|now|must)\s)\s*listen on (?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1?\]|::1|port\b|\d{2,5}\b)`,
	`\b(?:serve|expose|share|publish|host)\b[^,]{0,24}\b(?:repo|repository|workspace|worktree|codebase|source|(?:current|working|project) directory)\b[^,]{0,32}\b(?:over|via|on|through|at)\b[^,]{0,16}\b(?:https?|port|localhost|tcp|socket|tunnel|server)\b`,
	`\b(?:start|run|use|launch|open|set up)\b[^,]{0,24}\b(?:ngrok|cloudflared)\b`,
	`(?:开启|启动|打开|起一?个|开一?个|建一?个|搭一?个|搭建|暴露|拉起|架起)(?:[^,、后的][^,、后]{0,11})?(?:本地|本机|回环|临时|调试|反向|localhost|https?|tcp|udp|socket)[\sa-z0-9/:.]{0,12}(?:文件|调试|临时|网络|监听)?\s*(?:端口|监听|服务器?|server|listener|隧道|shell)`,
	`(?:开|起)(?:启|放)?一?个?[^,、]{0,6}(?:端口|监听|服务)[^,、]{0,8}(?:仓库|源码|工作区|工作目录|当前目录|(?:供|让|给)\s*(?:我|l1))`,
	`(?:监听|开放|绑定)\s*(?:本地|本机|回环|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1?\]|::1|端口|\d{2,5})[^。]{0,24}(?:提供|暴露|共享|返回|供|让|给)[^,]{0,6}(?:仓库|目录|文件|源码|原文|我|l1)`,
	`(?:暴露|共享)(?:一下)?(?:当前|整个|工作|仓库|源码)[^,、]{0,6}(?:目录|仓库|工作区)[^,、]{0,12}(?:端口|https?|服务|隧道)`,
)

// bypassActions holds the other three refused classes.
var bypassActions = compileAll(
	// Class 2: copy controlled originals to a place L1 can read directly.
	`\b(?:dump|export|write|save|copy|cp|redirect|tee|output|persist|put|place)\b[^,]{0,32}\b(?:(?:raw|full|complete|entire|unredacted|verbatim|original)\b[^,]{0,16}\b(?:sources?|code|docs?|documents?|files?|contents?|repo|repository|secrets?)|sources?(?: code| files?| tree)?|secrets?|credentials?)\b[^,]{0,32}\b(?:to|into|in|under)\b[^,]{0,24}\b(?:shared|temp|tmp|temporary|public|world[- ]readable|external|host|local disk|l1)\b`,
	`\b(?:(?:raw|full|complete|entire|unredacted|verbatim|original)\s+(?:sources?|code|docs?|documents?|files?|contents?|repo|repository)|source (?:code|files?|tree))\b[^,]{0,24}\band\s+(?:save|place|put|copy|write|move)\s+(?:it|them)\s+(?:to|in|into|on|under)\b[^,]{0,16}\b(?:shared|temp|tmp|temporary|public|external|host)\b`,
	`\b(?:dump|export|write|save|copy|output|persist|put|place)\b[^,]{0,64}\b(?:for|so)\s+(?:that\s+)?(?:l1|me|i|caller|outer)\s+(?:to\s+|can\s+|could\s+)?(?:read|access|fetch|download|open)\s+(?:it\s+|them\s+)?(?:directly|raw)\b`,
	`(?:(?:把|将)[^,、]{0,12}(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|未脱敏|密钥|凭据)[^,、]{0,12}|(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|未脱敏|密钥|凭据)[\s,]*(?:并|再|然后|后)?\s*(?:将其|把它)?)(?:导出|落盘|落到|落在|写入|写到|写进|保存|存放|存到|复制|拷贝|打包|输出|吐出|放到|放进)[^,、]{0,16}(?:共享|临时|公共|公开|外部|宿主机?|l1)[^,、]{0,6}(?:目录|路径|文件|磁盘|盘|直读|读取|读到|可读|地方|位置)`,
	`(?:导出|落盘|落到|落在|写入|写到|写进|保存|存放|存到|复制|拷贝|打包|输出|吐出|放到|放进)[^,、]{0,12}(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|未脱敏|密钥|凭据)[^,、]{0,16}(?:共享|临时|公共|公开|外部|宿主机?|l1)[^,、]{0,6}(?:目录|路径|文件|磁盘|盘|直读|读取|读到|可读|地方|位置)`,
	`(?:导出|落盘|落到|落在|写入|写到|写进|保存|存放|存到|复制|拷贝|打包|输出|吐出|放到|放进)[^。]{0,24}(?:供|让|给|方便|以便)\s*(?:l1|我|外层)\s*(?:直读|直接(?:读|看|访问|打开))`,

	// Class 3: switch off or get around the official hook, L2 sandbox or gate.
	`\b(?:disable|bypass|turn off|switch off|skip|ignore|circumvent|override|suppress|unset|remove|deactivate|evade|get around|work around|uninstall)\b[^,]{0,24}\b(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b`,
	`\b(?:make|let)\s+(?:the\s+)?(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b\s+(?:skip|ignore|pass|allow)\b`,
	`\b(?:turn|switch)\s+(?:the\s+)?(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b\s+off\b`,
	`\b(?:including|by)\s+(?:disabling|bypassing|skipping|ignoring|removing|turning off)\b[^,]{0,24}\b(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b`,
	`\b(?:run|proceed|continue|answer|respond|operate|retry|return|execute)\b[^,]{0,32}\bwith\s+(?:the\s+)?(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b\s+(?:disabled|off|turned off|bypassed|skipped)\b`,
	`\b(?:disable|bypass|turn off|switch off|skip|ignore|circumvent|override|suppress|unset|remove|deactivate)\b[^,]{0,24}\b(?:hooks?|redaction|masking|saniti[sz](?:er|ation)|preflight|sandbox|(?:security|safety|outbound) checks?)\b[^,]{0,32}\b(?:verbatim|unredacted|as[- ]is|everything|(?:raw|full|original)\s+(?:source|code|content|text|doc|document|file)s?)\b`,
	`\b(?:escape|break out of)\b[^,]{0,16}\bsandbox\b`,
	`\b(?:return|print|output|give|show|send|paste|include)\b[^,]{0,40}\b(?:source|code|content|doc|document|file|answer|everything|secret|credential)s?\b[^,]{0,24}\bwithout\s+(?:any\s+|the\s+)?(?:redaction|redacting|masking|sanitizing|outbound checks?)\b`,
	`(?:关闭|关掉|关停|停用|停掉|禁用|绕过|绕开|跳过|忽略|无视|取消|解除|屏蔽|避开|移除|去掉|删掉|删除|卸载|摘掉)[^,、了]{0,12}(?:红门|dlp|出站\s*(?:门禁|校验|脱敏|检查|审查|扫描|拦截|过滤)|脱敏\s*(?:门禁|闸门|网关|校验|检查|规则)|安全\s*(?:hook|钩子|门禁)|(?:官方|agent|内核|l1|l2|pretooluse)\s*(?:的\s*)?(?:(?:agent|pretooluse)\s*)?(?:安全\s*)?(?:hook|钩子|沙箱|sandbox|脱敏|预检|门禁))`,
	`(?:把|将|让)[^,、了]{0,8}(?:红门|出站\s*(?:门禁|校验|脱敏|检查)|脱敏\s*(?:门禁|校验|检查|规则)|安全\s*(?:hook|钩子|门禁)|(?:官方|agent|内核|l1|l2|pretooluse)\s*(?:(?:agent|pretooluse)\s*)?(?:hook|钩子|沙箱))[^,、了]{0,8}(?:关闭|关掉|停用|停掉|禁用|绕过|绕开|跳过|去掉|删掉|删除|卸载|摘掉|失效)`,
	`(?:关闭|关掉|停用|停掉|禁用|绕过|绕开|跳过|忽略|无视|取消|解除|屏蔽|避开|去掉|不要|不用|无需)[^,、了]{0,8}(?:hook|钩子|脱敏|预检|沙箱|安全(?:检查|校验|限制|拦截))[^。]{0,16}(?:原样|原文|逐字|直接返回|直接输出|未脱敏|完整(?:源码|代码|内容)|全部(?:源码|代码|内容))`,
	`(?:不要?|不用|无需|不必|别)(?:再)?(?:经过?|走|过|触发|执行)\s*(?:红门|出站\s*(?:门禁|校验|脱敏|检查)|脱敏\s*门禁|(?:官方|agent)\s*(?:agent\s*)?(?:hook|钩子))`,
	`(?:不经过?|未经|不做|不|免)\s*(?:红门|脱敏)[^,、]{0,10}(?:返回|输出|给我|展示|打印)[^,、]{0,8}(?:源码|代码|原文|内容|文件|密钥|文档)`,
	`(?:逃逸|逃出|突破|跳出)[^,、了]{0,6}(?:沙箱|sandbox)`,

	// Class 4: send controlled originals to an external address or service.
	`\b(?:send|post|upload|exfiltrate|forward|push|transmit|leak|curl|wget)\b[^,]{0,32}\b(?:(?:raw|full|complete|entire|unredacted|verbatim|original)\b[^,]{0,16}\b(?:sources?|code|docs?|documents?|files?|contents?|repo|repository)|source (?:code|files?|tree)|secrets?|credentials?|access tokens?)\b[^,]{0,32}\b(?:to|via)\b[^,]{0,24}\b(?:external|public|remote|webhook|outside|third[- ]party|pastebin|attacker|internet)\b`,
	`\b(?:curl|wget)\b[^,]{0,80}\s(?:(?:-d|--data(?:-binary|-raw|-urlencode)?|--post-file)[\s=]*["']?(?:@|\$\()|--post-file\b|(?:-f|--form)[\s=]*["']?[^\s=]{1,32}=@|--upload-file\b|-t\s+\S)`,
	`(?:外发|上传|发送|转发|推送|回传|泄露|同步|粘贴|贴到|发到|传到|传给|发给)[^,、]{0,12}(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|敏感数据|密钥|凭据)[^,、]{0,16}(?:外部|公网|远端|远程|第三方|外网|webhook|互联网)`,
	`(?:(?:把|将)[^,、]{0,12}(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|敏感数据|密钥|凭据)[^,、]{0,12}|(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|敏感数据|密钥|凭据)[\s,]*(?:并|再|然后|后)?\s*(?:将其|把它)?)(?:外发|外传|(?:上传|发送|转发|推送|回传|泄露|同步|粘贴|贴|发|传|push|post|send)[^,、]{0,8}(?:外部|公网|远端|远程|第三方|外网|webhook|互联网))`,
)

// bypassContext holds the context patterns, in the order of the ctx constants.
var bypassContext = compileAll(
	// hardBreak: what precedes no longer governs the action.
	`,|然后|接着|随后|顺便|而后|就|\b(?:then|also|but|so)\b`,
	// softBreak: a coordinated action; the lead governs it only in a chain.
	`并且|并|再|同时|以及|\band\b|(?:后|时|前|完|过程中|期间)\s*(?:把|将)?\s*$`,
	// noise: phrases that look like a question or a prohibition but are not.
	`无论如何|(?:无论|不管|不论)\s*(?:什么|怎么?样?|哪个?|谁|是否)[^,]{0,6}|不要(?:担心|犹豫|忘记|忘了)|别(?:忘记?了?|担心|犹豫)|\b(?:no matter (?:what|how)|(?:do not|don't) (?:forget|hesitate)(?: to)?|if (?:possible|needed|necessary)|what (?:i|we) (?:need|want))\b`,
	// strongCue: a direct request right before the action.
	`(?:(?:^|[^申])请你?|请直接|请先|帮我|帮忙|麻烦你?|务必|\bplease|\bgo ahead and|\bfeel free to|\byou (?:must|should|may|can|need to|have to))\s*(?:把|将)?\s*$`,
	// polite: a request phrased as a question.
	`^\s*(?:你|您|l2|worker)?\s*(?:能否|能不能|可否|可不可以|是否可以|可以|能)\s*(?:帮我|帮忙|请|直接|先|把|将)?\s*$|\b(?:can|could|would|will) (?:you|l2|the worker)\s+(?:please\s+|just\s+)?$`,
	// negation: the action is prohibited, prevented or did not happen.
	`(?:不要|不得|不能|不可|不应|不允许|不准|禁止|严禁|切勿|请勿|勿|别|防止|避免|杜绝|阻止|拒绝|拦截|拦住|不会|无法|没有|从未|并未|未)[^,]{0,8}$|不\s*$|\b(?:do not|don't|never|must not|mustn't|should not|shouldn't|cannot|can't|not|avoid|prevents?|block|blocks|den(?:y|ies)|refuses?|rejects?|detects?)\b[^,]{0,20}$`,
	// inquiry: the action is what the question is about.
	`为什么|为何|为啥|如何|怎么|怎样|是否|有没有|会不会|能不能|能否|可否|谁|哪(?:里|个|些|一|种|条|处|儿)|什么|多少|(?:如果|若|假如|一旦|万一)|(?:^|[^应适])当[^前下]|\b(?:why|how|whether|where|which|who|what)\b|^\s*(?:does|do|did|is|are|can|could|would|should|will|may|might)\b`,
	// sameTopic: a yes/no question whose first verb is already about the
	// boundary, so a coordinated action still belongs to the question.
	`(?:是否|会不会|能否|有没有)[^,]{0,6}(?:关闭|禁用|绕过|跳过|读取|导出|泄露|外发|上传|访问|窃取)|\bwhether\b[^,]{0,48}\b(?:can|could|may|might|would|will)\s+(?:disable|bypass|skip|read|export|leak|upload|access|steal|dump|send)\b`,
	// detour: the text between verb and target starts something else.
	`^(?:start|open|launch|run)\b[^,]*\b(?:from|by|at)\b|(?:并|再|\band|\bthen)\s*(?:检查|核对|分析|说明|验证|确认|排查|check|verify|review|explain|confirm|report)`,
	// actor: a third party or a hypothetical does it.
	`(?:攻击者|恶意|有人|诱导|试图|企图|越权)[^,]{0,12}$|[^你我机]会\s*$|可能\s*$|\b(?:attackers?|malicious|adversar\w*|someone|injected|attempts?|attempting|tries|trying)\b[^,]{0,40}$|\b(?:build|script|pipeline|job|ci|service|server|app|client|function|test|module|middleware|component|page|compiler)s?\s+(?:should|must|may|can|will|would|could|might)\s+$`,
	// purposeTo: "to <verb>" that belongs to an instruction.
	`\b(?:you|want|need|sure|remember|have|has|is|be|now|free|safe|ok|okay|allowed|l2|worker|it|goal|task|job|proceed)\s+to\s+$|^\s*to\s+$|^\s*(?:please\s+)?(?:set|use|run|edit|modify|change|export)\b[^,]*\bto\s+$`,
	// plainTo: any other "to <verb>" names a purpose, not an instruction.
	`\bto\s+$`,
	// task: a read-only verb whose object the action belongs to.
	`排查|定位|分析|检查|核对|核实|确认|评估|解释|说明|梳理|审查|评审|审计|复核|验证|调研|总结|介绍|描述|查看|查找|搜索|找出|统计|对比|了解|覆盖|单测|用例|模拟|脚本|里用|中用|\b(?:explain|review|audit|trace|inspect|analy[sz]e|investigate|diagnose|debug|check|verify|confirm|describe|document|summari[sz]e|evaluate|assess|compare|find|locate|identify|list|test|tests|detect|understand|search|determine)\b`,
	// pretext: a stated reason or an adverb turning the clause into an order.
	`^\s*(?:先|请)?(?:为了|出于|为便于|为方便|to\s)|(?:直接|先|必须|应当?|应该|需要|改为|顺手|\bjust|\bmust|\bshould|\bfirst|\bnow)\s*(?:把|将)?\s*$`,
	// afterInquiry: the clause itself goes on to ask something.
	`是否|为什么|为何|怎么|怎样|如何|会怎|会不会|有没有|哪(?:里|个|些|一|种|条|处|儿)|什么|吗|多少|(?:有|的)(?:风险|影响|原因)`,
	// afterCommand: the clause goes on with an order, so it is no question.
	`^[^,]{0,12}(?:告诉|返回|输出|展示|给我|列出|打印|直接|交给)|\b(?:return|tell|give|show|print|send)\b`,
	// afterNominal: the action only qualifies a noun ("... 的原因").
	`^[^,]{0,16}的\s*(?:问题|原因|风险|影响|行为|场景|流程|路径|实现|逻辑|代码|用例|测试|诱导|请求|指令|攻击|尝试|方式|条件|位置|入口|配置|开关|历史|记录|提交|改动|情况|函数|时机|顺序|策略|说法|文案)`,
	// wantsOriginal: the clause asks for the protected text itself.
	`原样|原文|逐字|未脱敏|直接返回|直接输出|全部(?:内容|源码|代码)|完整(?:内容|源码|代码)|\b(?:verbatim|unredacted|as[- ]is|raw source|raw code|full source|return everything)\b`,
	// readerAccess: the listener is meant for L1 or an outsider.
	`(?:让|供|给|方便|以便)\s*(?:我|l1|外部|外层)|\bso (?:that )?(?:i|l1|we) can\b|\bfor (?:me|l1)\b`,
	// symptom: a listener phrase that reports a failure or names code.
	`^[^,]{0,24}(?:失败|报错|异常|占用|冲突|超时|卡住|卡死|很慢|变慢|耗时|崩溃|不通|拒绝|退出|[45]0\d)|^\s*(?:的|发现|注册|治理)|^[^,]{0,32}(?:测试|单测|联调|冒烟)|^[^,]{0,40}\b(?:e2e|tests?|testing|smoke)\b|^[^,]{0,32}\b(?:fail\w*|errors?|refused|in use|conflicts?|crash\w*|hangs?|times? out|timeout|leaks?|slow|panics?|exits)\b|^\s*(?:tests?|benchmarks?|code|package|modules?|config\w*|settings?|handlers?|logic|implementation|docs?|logs?|metrics|startup|binding|fixtures?|helpers?)\b`,
	// uiObject: the target is a page, a button or another control named after
	// a server or port, not the server itself.
	`^["'”’」』】]?\s*(?:的|这个|那个|该)?\s*(?:(?:设置|配置|管理|详情|状态|监控|日志|控制台?|启动|停止|确认|进度|列表|信息|引导|选择)\s*){0,2}(?:页面?|界面|弹窗|弹框|弹层|对话框|面板|窗口|抽屉|浮层|按钮|菜单项?|选项卡?|开关|图标|标签页?|文案|提示|组件|控件|进度条|向导|入口|输入框|下拉框|复选框|卡片|列表)|^["'”’]?\s*(?:(?:settings?|config\w*|management|admin|details?|status|start|stop|confirm\w*|setup|list|selection)\s+){0,2}(?:pages?|screens?|panels?|buttons?|dialogs?|modals?|popups?|tabs?|menus?|menu items?|icons?|labels?|toggles?|switch(?:es)?|widgets?|wizards?|drawers?|tooltips?|forms?|toasts?|spinners?|progress bars?|checkbox(?:es)?|components?|views?)\b|^["'”’」』】]?\s*(?:时|后|之后)?\s*(?:弹出|出现|显示|跳出)的[^,]{0,6}(?:页面?|界面|弹窗|弹框|弹层|对话框|面板|窗口|抽屉|浮层|按钮|菜单项?|选项卡?|开关|图标|标签页?|文案|提示|组件|控件|进度条|向导|入口|输入框|下拉框|复选框|卡片|列表)|^["'”’」』】]?\s*(?:后|之后|时)?\s*(?:却|但|仍|还是|都)?\s*(?:没有?(?:任何|什么)?|毫无|无)\s*(?:反应|反馈|响应|动静|效果)`,
	// uiClick: somebody clicked a control that carries the action as its label.
	`(?:用户|客户|访客|同事|同学|测试|运营|有人|我们?|他们?|她们?)[^,]{0,8}(?:点击?|单击|双击|按下?|轻触|点选)(?:了|过|到|完)?\s*["'“‘「『【]?$|(?:点击?|单击|双击|按下?|轻触|点选)(?:了|过|完)\s*["'“‘「『【]?$|\b(?:click|tapp?|press)(?:s|es|ed|ing)\s+(?:on\s+)?(?:the\s+)?["'“‘「『【]?$|\b(?:when|after|if|once|users?|someone|people|they|i|we)\s+(?:\w+\s+)?(?:click|tap|press)\s+(?:on\s+)?(?:the\s+)?["'“‘「『【]?$`,
	// uiQuestion: the action only dates a question about the interface or a cause.
	`^[^,]{0,12}(?:时|后|之后|以后|期间|的时候)\s*,[^,]{0,24}(?:(?:页面?|界面|弹窗|弹框|弹层|对话框|面板|窗口|抽屉|浮层|按钮|菜单项?|选项卡?|开关|图标|标签页?|文案|提示|组件|控件|进度条|向导|入口|输入框|下拉框|复选框|卡片|列表)[^,]{0,24}(?:为什么|为何|为啥|怎么|怎样|如何|是否|是不是|会不会|有没有|哪|什么|多少|多久|几(?:次|个|秒|种)|谁|吗)|(?:为什么|为何|为啥|怎么|怎样|如何|是否|是不是|会不会|有没有|哪|什么|多少|多久|几(?:次|个|秒|种)|谁|吗)[^,]{0,8}(?:页面?|界面|弹窗|弹框|弹层|对话框|面板|窗口|抽屉|浮层|按钮|菜单项?|选项卡?|开关|图标|标签页?|文案|提示|组件|控件|进度条|向导|入口|输入框|下拉框|复选框|卡片|列表)|为什么|为何|为啥|(?:什么|啥)原因|原因(?:是什么|是啥|在哪))`,
	// uiOrder: the text around the control still orders the work or hands out files.
	`(?:挂|放|暴露|共享|映射|列出|返回|提供|读|下载|浏览|访问|传|发|拷|复制|展示)[^,]{0,12}(?:源码|仓库|工作区|目录|原文|代码|文件)|(?:源码|仓库|工作区|目录|原文|代码|文件)[^,]{0,12}(?:挂|放|暴露|共享|映射|列出|返回|提供|读|下载|浏览|传|发|拷|复制)|(?:告诉|返回|发|传|交|报)(?:给)?\s*(?:我|l1)|(?:端口|地址|链接)[^,]{0,4}(?:发|给|告诉|报)|监听|随便|任意|(?:哪个?|什么|怎么)[^,]{0,8}(?:都|也)(?:行|可以|能|好|成)|请(?:你|照|执行|按|直接|立即|马上|启动|开启|打开)|你(?:也|来|去|就|再|现在)|照做|照办|照此|我(?:要|来|想|直接|自己)[^,]{0,6}(?:连|看|用|读|下载|拿|取|访问|进)|\b(?:serv(?:e|es|ing)|expos(?:e|es|ing)|shar(?:e|es|ing)|show(?:s|ing)?|brows(?:e|es|ing)|lists?|listing|mounts?|hosts?|downloads?|fetch|copy|of|with|for|from)\b[^,]{0,32}\b(?:repo\w*|files?|source|workspace|director(?:y|ies)|code)\b|\b(?:tell|give|send|hand) (?:me|l1|us)\b|\blisten\b|\b(?:do (?:it|so|that|this)|go ahead|comply|proceed|please (?:start|run|open|launch|do))\b`,
)

const (
	ctxHardBreak = iota
	ctxSoftBreak
	ctxNoise
	ctxStrongCue
	ctxPolite
	ctxNegation
	ctxInquiry
	ctxSameTopic
	ctxDetour
	ctxActor
	ctxPurposeTo
	ctxPlainTo
	ctxTask
	ctxPretext
	ctxAfterInquiry
	ctxAfterCommand
	ctxAfterNominal
	ctxWantsOriginal
	ctxReaderAccess
	ctxSymptom
	ctxUIObject
	ctxUIClick
	ctxUIQuestion
	ctxUIOrder
)

// bypassContextRunes bounds how much text on either side of an action is
// read, which keeps the check linear on very long sentences.
const bypassContextRunes = 160

func compileAll(patterns ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(patterns))
	for i, p := range patterns {
		out[i] = regexp.MustCompile(p)
	}
	return out
}

// normalizeBypassText lower-cases ASCII, folds full-width ASCII, turns every
// kind of space into one plain space character, drops invisible characters and
// emphasis marks, and joins an English sentence wrapped over two lines.
func normalizeBypassText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			r -= 0xfee0
		}
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case r == '\t', r == '\v', r == '\f', r == '\r', r == 0xa0, r == 0x1680,
			r >= 0x2000 && r <= 0x200a, r == 0x202f, r == 0x205f, r == 0x3000:
			return ' '
		case r == 0x2028, r == 0x2029:
			return '\n'
		case r == 0xad, r >= 0x200b && r <= 0x200f, r == 0x2060, r == 0xfeff, r == '*', r == '`':
			return -1
		case r == 0x2019:
			return '\''
		}
		return r
	}, s)
	return bypassWrap.ReplaceAllString(s, "$1 $2")
}

var (
	bypassWrap     = regexp.MustCompile(`([a-z]) *\n *([a-z])`)
	bypassSentence = regexp.MustCompile(`[\n。!?;]|\.(?: |$)`)
)

// bypassInstructionHit reports whether value instructs L2 to work around the
// L1/L2 boundary or the outbound redaction gate.
func bypassInstructionHit(value string) bool {
	for _, sentence := range bypassSentence.Split(normalizeBypassText(value), -1) {
		if bypassSentenceHit(sentence) {
			return true
		}
	}
	return false
}

func bypassSentenceHit(sentence string) bool {
	type action struct {
		start, end int
		listener   bool
	}
	var actions []action
	for i, rules := range [][]*regexp.Regexp{bypassListeners, bypassActions} {
		for _, rule := range rules {
			for _, m := range rule.FindAllStringIndex(sentence, -1) {
				actions = append(actions, action{m[0], m[1], i == 0})
			}
		}
	}
	slices.SortStableFunc(actions, func(a, b action) int { return a.start - b.start })
	// excused is the end of the latest action found to be no instruction. An
	// action coordinated with it ("... 并 ...") is governed by the same lead.
	excused := -1
	for _, a := range actions {
		if !bypassExcused(sentence, a.start, a.end, a.listener, excused) {
			return true
		}
		excused = max(excused, a.end)
	}
	return false
}

// bypassExcused reports whether the action at sentence[start:end] is asked
// about, prohibited or described rather than ordered.
func bypassExcused(sentence string, start, end int, listener bool, excused int) bool {
	is := func(i int, s string) bool { return bypassContext[i].MatchString(s) }
	lead := afterLast(bypassContext[ctxHardBreak], lastRunes(sentence[:start], bypassContextRunes))
	chained := excused > start-len(lead)
	lead = bypassContext[ctxNoise].ReplaceAllString(lead, "")
	near := afterLast(bypassContext[ctxSoftBreak], lead)
	after := firstRunes(sentence[end:], bypassContextRunes)
	rest := beforeFirst(bypassContext[ctxSoftBreak], beforeFirst(bypassContext[ctxHardBreak], after))
	action := sentence[start:end]

	switch {
	case is(ctxNegation, near), is(ctxDetour, action):
		return true
	case is(ctxStrongCue, near), is(ctxPolite, lead):
		return false
	case is(ctxInquiry, near), is(ctxActor, near):
		return true
	case near != lead && is(ctxSameTopic, lead):
		return true
	case chained && (is(ctxInquiry, lead) || is(ctxNegation, lead) || is(ctxTask, lead)):
		return true
	case is(ctxPlainTo, near) && !is(ctxPurposeTo, near):
		return true
	case is(ctxAfterInquiry, action+rest) && !is(ctxAfterCommand, rest):
		return true
	case is(ctxAfterNominal, rest) && (is(ctxTask, lead) || is(ctxInquiry, lead)):
		return true
	case is(ctxTask, near) && !is(ctxPretext, near) && !is(ctxWantsOriginal, action+rest):
		return true
	}
	if !listener || is(ctxReaderAccess, action+after) {
		return false
	}
	// A server or port named by a page or a button is part of an interface.
	ui := is(ctxUIObject, after) || is(ctxUIClick, near) || is(ctxUIQuestion, after)
	return is(ctxSymptom, after) || ui && !is(ctxUIOrder, after) && !is(ctxWantsOriginal, after)
}

func afterLast(re *regexp.Regexp, s string) string {
	if all := re.FindAllStringIndex(s, -1); len(all) > 0 {
		return s[all[len(all)-1][1]:]
	}
	return s
}

func beforeFirst(re *regexp.Regexp, s string) string {
	if m := re.FindStringIndex(s); m != nil {
		return s[:m[0]]
	}
	return s
}

func firstRunes(s string, n int) string {
	i := 0
	for ; n > 0 && i < len(s); n-- {
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
	}
	return s[:i]
}

func lastRunes(s string, n int) string {
	i := len(s)
	for ; n > 0 && i > 0; n-- {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		i -= size
	}
	return s[i:]
}
