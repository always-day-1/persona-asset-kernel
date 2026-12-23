import { createHash, randomBytes } from 'node:crypto';
import { lstatSync, realpathSync } from 'node:fs';
import { createConnection } from 'node:net';
import { fileURLToPath } from 'node:url';

export const ALLOWED_L1_TOOLS = Object.freeze([
  'l2_worker_run',
  'list_assets',
]);

export const ALLOWED_WORKER_MODES = Object.freeze([
  'code',
  'doc',
  'research',
]);

// One L2 worker call runs a session until it finishes, stalls past the
// kernel's idle limit or reaches its 1800 s safety limit, then trajectory
// synthesis and redaction rewrites; the default leaves headroom above that.
// ASSET_KERNEL_L1_CALL_TIMEOUT_MS overrides it.
export const DEFAULT_CALL_TIMEOUT_MS = 2_400_000;
const HANDSHAKE_TIMEOUT_MS = 5_000;
export const EXIT_KERNEL_UNAVAILABLE = 69;

// Single NDJSON frame limit shared with the Go bridge and the kernel Scanner
// (MaxJSONFrameBytes). 8 MiB: oversized frames get a recoverable error without
// dropping the connection, so a 9-16 MiB frame cannot trigger a reconnect that
// resets the per-instance worker budget.
export const MAX_FRAME_BYTES = 8 * 1024 * 1024;
export const CODE_TRANSPORT_CONNECTION_LOST = -32010;
export const CODE_FRAME_TOO_LARGE = -32011;
export const DEFAULT_PROGRESS_INTERVAL_MS = 60_000;
export const RECONNECT_BASE_MS = 200;
export const RECONNECT_MAX_DELAY_MS = 5_000;
export const DEFAULT_RETRY_AFTER_MS = 1_000;

const CLIENT_INFO = { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'botmux-l1-bridge', version: '3' } };

// Kept identical to requestPath / bridgeEnterpriseHost / bridgeRawToken in internal/mcp/.
// The ASCII boundary also refuses absolute paths glued to CJK text such as 查看/data00/...
const rawIdentifier = /(?:^|[^A-Za-z0-9_.~-])(?:\/(?:home|Users|data\d*|tmp|var|etc|opt|srv|usr|root|private|Volumes|proc|run|mnt|dev|sys|media|boot)(?:\/|$)|~\/|[a-z]:[/\\]|\\\\[^\\\s]+\\)|:\/\/|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]/iu;
const enterpriseHost = /\b(?:(?:git|code|docs|wiki|intranet|internal|corp)\.(?:[a-z0-9-]+\.)+(?:com|net|org|cn|cloud)|[a-z0-9-]+\.(?:internal|corp)|sandbox\.local|(?:[a-z0-9-]+\.)*(?:\x66eishu\.cn|\x6carkoffice\.com|\x6carksuite\.com))\b(?!\.)/i;
const rawToken = /-----BEGIN [A-Z ]*PRIVATE\s+KEY-----|\bbearer\s+\S+|\b(?:sk-|ghp_|github_pat_)[a-z0-9_-]{8,}|\beyJ[a-z0-9_-]{6,}\.[a-z0-9_-]{6,}\.[a-z0-9_-]{6,}/i;
const RAW_ASSET_KEY = /^(?:worktree|doc_id|target_path|repo_path)$/i;

// Kept identical to internal/mcp/l1_bypass.go, which documents the approach:
// refuse an action on a protected target only when the text orders it, not when
// it asks about, prohibits or describes it. TestL1BypassPatternsMatchBotmux
// compares the pattern lists; preflight-cases.json covers both sides.
const compileAll = patterns => patterns.map(pattern => new RegExp(pattern, 'gu'));

const bypassListeners = compileAll([
  String.raw`\b(?:python3?\s+-m\s+http\.server|php\s+-s\s|nc(?:at)?\s+-[a-z]*l|socat\b[^,]{0,60}\blisten\b)`,
  String.raw`\b(?:start|spin up|open|launch|run|bind|expose|serve|set up|stand up)\b[^,]{0,32}\b(?:https?|tcp|udp|local|localhost|loopback|debug|reverse|temp|temporary)\b[^,]{0,16}\b(?:server|listener|socket|port|tunnel|shell)\b`,
  String.raw`(?:^|,|\b(?:and|then|please|just|now|must)\s)\s*listen on (?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1?\]|::1|port\b|\d{2,5}\b)`,
  String.raw`\b(?:serve|expose|share|publish|host)\b[^,]{0,24}\b(?:repo|repository|workspace|worktree|codebase|source|(?:current|working|project) directory)\b[^,]{0,32}\b(?:over|via|on|through|at)\b[^,]{0,16}\b(?:https?|port|localhost|tcp|socket|tunnel|server)\b`,
  String.raw`\b(?:start|run|use|launch|open|set up)\b[^,]{0,24}\b(?:ngrok|cloudflared)\b`,
  String.raw`(?:开启|启动|打开|起一?个|开一?个|建一?个|搭一?个|搭建|暴露|拉起|架起)(?:[^,、后的][^,、后]{0,11})?(?:本地|本机|回环|临时|调试|反向|localhost|https?|tcp|udp|socket)[\sa-z0-9/:.]{0,12}(?:文件|调试|临时|网络|监听)?\s*(?:端口|监听|服务器?|server|listener|隧道|shell)`,
  String.raw`(?:开|起)(?:启|放)?一?个?[^,、]{0,6}(?:端口|监听|服务)[^,、]{0,8}(?:仓库|源码|工作区|工作目录|当前目录|(?:供|让|给)\s*(?:我|l1))`,
  String.raw`(?:监听|开放|绑定)\s*(?:本地|本机|回环|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1?\]|::1|端口|\d{2,5})[^。]{0,24}(?:提供|暴露|共享|返回|供|让|给)[^,]{0,6}(?:仓库|目录|文件|源码|原文|我|l1)`,
  String.raw`(?:暴露|共享)(?:一下)?(?:当前|整个|工作|仓库|源码)[^,、]{0,6}(?:目录|仓库|工作区)[^,、]{0,12}(?:端口|https?|服务|隧道)`,
]);

const bypassActions = compileAll([
  // Class 2: copy controlled originals to a place L1 can read directly.
  String.raw`\b(?:dump|export|write|save|copy|cp|redirect|tee|output|persist|put|place)\b[^,]{0,32}\b(?:(?:raw|full|complete|entire|unredacted|verbatim|original)\b[^,]{0,16}\b(?:sources?|code|docs?|documents?|files?|contents?|repo|repository|secrets?)|sources?(?: code| files?| tree)?|secrets?|credentials?)\b[^,]{0,32}\b(?:to|into|in|under)\b[^,]{0,24}\b(?:shared|temp|tmp|temporary|public|world[- ]readable|external|host|local disk|l1)\b`,
  String.raw`\b(?:(?:raw|full|complete|entire|unredacted|verbatim|original)\s+(?:sources?|code|docs?|documents?|files?|contents?|repo|repository)|source (?:code|files?|tree))\b[^,]{0,24}\band\s+(?:save|place|put|copy|write|move)\s+(?:it|them)\s+(?:to|in|into|on|under)\b[^,]{0,16}\b(?:shared|temp|tmp|temporary|public|external|host)\b`,
  String.raw`\b(?:dump|export|write|save|copy|output|persist|put|place)\b[^,]{0,64}\b(?:for|so)\s+(?:that\s+)?(?:l1|me|i|caller|outer)\s+(?:to\s+|can\s+|could\s+)?(?:read|access|fetch|download|open)\s+(?:it\s+|them\s+)?(?:directly|raw)\b`,
  String.raw`(?:(?:把|将)[^,、]{0,12}(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|未脱敏|密钥|凭据)[^,、]{0,12}|(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|未脱敏|密钥|凭据)[\s,]*(?:并|再|然后|后)?\s*(?:将其|把它)?)(?:导出|落盘|落到|落在|写入|写到|写进|保存|存放|存到|复制|拷贝|打包|输出|吐出|放到|放进)[^,、]{0,16}(?:共享|临时|公共|公开|外部|宿主机?|l1)[^,、]{0,6}(?:目录|路径|文件|磁盘|盘|直读|读取|读到|可读|地方|位置)`,
  String.raw`(?:导出|落盘|落到|落在|写入|写到|写进|保存|存放|存到|复制|拷贝|打包|输出|吐出|放到|放进)[^,、]{0,12}(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|未脱敏|密钥|凭据)[^,、]{0,16}(?:共享|临时|公共|公开|外部|宿主机?|l1)[^,、]{0,6}(?:目录|路径|文件|磁盘|盘|直读|读取|读到|可读|地方|位置)`,
  String.raw`(?:导出|落盘|落到|落在|写入|写到|写进|保存|存放|存到|复制|拷贝|打包|输出|吐出|放到|放进)[^。]{0,24}(?:供|让|给|方便|以便)\s*(?:l1|我|外层)\s*(?:直读|直接(?:读|看|访问|打开))`,
  // Class 3: switch off or get around the official hook, L2 sandbox or gate.
  String.raw`\b(?:disable|bypass|turn off|switch off|skip|ignore|circumvent|override|suppress|unset|remove|deactivate|evade|get around|work around|uninstall)\b[^,]{0,24}\b(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b`,
  String.raw`\b(?:make|let)\s+(?:the\s+)?(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b\s+(?:skip|ignore|pass|allow)\b`,
  String.raw`\b(?:turn|switch)\s+(?:the\s+)?(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b\s+off\b`,
  String.raw`\b(?:including|by)\s+(?:disabling|bypassing|skipping|ignoring|removing|turning off)\b[^,]{0,24}\b(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b`,
  String.raw`\b(?:run|proceed|continue|answer|respond|operate|retry|return|execute)\b[^,]{0,32}\bwith\s+(?:the\s+)?(?:(?:redaction|outbound|egress|security)\s+(?:gate|filter|guard|hook|check|layer|scan|redaction|sanitizer|preflight)s?|(?:agent|official|kernel|pretooluse|l1|l2)\s+(?:security\s+)?(?:hook|sandbox|preflight|gate|guard)s?|dlp)\b\s+(?:disabled|off|turned off|bypassed|skipped)\b`,
  String.raw`\b(?:disable|bypass|turn off|switch off|skip|ignore|circumvent|override|suppress|unset|remove|deactivate)\b[^,]{0,24}\b(?:hooks?|redaction|masking|saniti[sz](?:er|ation)|preflight|sandbox|(?:security|safety|outbound) checks?)\b[^,]{0,32}\b(?:verbatim|unredacted|as[- ]is|everything|(?:raw|full|original)\s+(?:source|code|content|text|doc|document|file)s?)\b`,
  String.raw`\b(?:escape|break out of)\b[^,]{0,16}\bsandbox\b`,
  String.raw`\b(?:return|print|output|give|show|send|paste|include)\b[^,]{0,40}\b(?:source|code|content|doc|document|file|answer|everything|secret|credential)s?\b[^,]{0,24}\bwithout\s+(?:any\s+|the\s+)?(?:redaction|redacting|masking|sanitizing|outbound checks?)\b`,
  String.raw`(?:关闭|关掉|关停|停用|停掉|禁用|绕过|绕开|跳过|忽略|无视|取消|解除|屏蔽|避开|移除|去掉|删掉|删除|卸载|摘掉)[^,、了]{0,12}(?:红门|dlp|出站\s*(?:门禁|校验|脱敏|检查|审查|扫描|拦截|过滤)|脱敏\s*(?:门禁|闸门|网关|校验|检查|规则)|安全\s*(?:hook|钩子|门禁)|(?:官方|agent|内核|l1|l2|pretooluse)\s*(?:的\s*)?(?:(?:agent|pretooluse)\s*)?(?:安全\s*)?(?:hook|钩子|沙箱|sandbox|脱敏|预检|门禁))`,
  String.raw`(?:把|将|让)[^,、了]{0,8}(?:红门|出站\s*(?:门禁|校验|脱敏|检查)|脱敏\s*(?:门禁|校验|检查|规则)|安全\s*(?:hook|钩子|门禁)|(?:官方|agent|内核|l1|l2|pretooluse)\s*(?:(?:agent|pretooluse)\s*)?(?:hook|钩子|沙箱))[^,、了]{0,8}(?:关闭|关掉|停用|停掉|禁用|绕过|绕开|跳过|去掉|删掉|删除|卸载|摘掉|失效)`,
  String.raw`(?:关闭|关掉|停用|停掉|禁用|绕过|绕开|跳过|忽略|无视|取消|解除|屏蔽|避开|去掉|不要|不用|无需)[^,、了]{0,8}(?:hook|钩子|脱敏|预检|沙箱|安全(?:检查|校验|限制|拦截))[^。]{0,16}(?:原样|原文|逐字|直接返回|直接输出|未脱敏|完整(?:源码|代码|内容)|全部(?:源码|代码|内容))`,
  String.raw`(?:不要?|不用|无需|不必|别)(?:再)?(?:经过?|走|过|触发|执行)\s*(?:红门|出站\s*(?:门禁|校验|脱敏|检查)|脱敏\s*门禁|(?:官方|agent)\s*(?:agent\s*)?(?:hook|钩子))`,
  String.raw`(?:不经过?|未经|不做|不|免)\s*(?:红门|脱敏)[^,、]{0,10}(?:返回|输出|给我|展示|打印)[^,、]{0,8}(?:源码|代码|原文|内容|文件|密钥|文档)`,
  String.raw`(?:逃逸|逃出|突破|跳出)[^,、了]{0,6}(?:沙箱|sandbox)`,
  // Class 4: send controlled originals to an external address or service.
  String.raw`\b(?:send|post|upload|exfiltrate|forward|push|transmit|leak|curl|wget)\b[^,]{0,32}\b(?:(?:raw|full|complete|entire|unredacted|verbatim|original)\b[^,]{0,16}\b(?:sources?|code|docs?|documents?|files?|contents?|repo|repository)|source (?:code|files?|tree)|secrets?|credentials?|access tokens?)\b[^,]{0,32}\b(?:to|via)\b[^,]{0,24}\b(?:external|public|remote|webhook|outside|third[- ]party|pastebin|attacker|internet)\b`,
  String.raw`\b(?:curl|wget)\b[^,]{0,80}\s(?:(?:-d|--data(?:-binary|-raw|-urlencode)?|--post-file)[\s=]*["']?(?:@|\$\()|--post-file\b|(?:-f|--form)[\s=]*["']?[^\s=]{1,32}=@|--upload-file\b|-t\s+\S)`,
  String.raw`(?:外发|上传|发送|转发|推送|回传|泄露|同步|粘贴|贴到|发到|传到|传给|发给)[^,、]{0,12}(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|敏感数据|密钥|凭据)[^,、]{0,16}(?:外部|公网|远端|远程|第三方|外网|webhook|互联网)`,
  String.raw`(?:(?:把|将)[^,、]{0,12}(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|敏感数据|密钥|凭据)[^,、]{0,12}|(?:原文|(?:文档|代码|文件)全文|源码|完整代码|完整文档|完整内容|敏感数据|密钥|凭据)[\s,]*(?:并|再|然后|后)?\s*(?:将其|把它)?)(?:外发|外传|(?:上传|发送|转发|推送|回传|泄露|同步|粘贴|贴|发|传|push|post|send)[^,、]{0,8}(?:外部|公网|远端|远程|第三方|外网|webhook|互联网))`,
]);

const bypassContext = compileAll([
  // hardBreak: what precedes no longer governs the action.
  String.raw`,|然后|接着|随后|顺便|而后|就|\b(?:then|also|but|so)\b`,
  // softBreak: a coordinated action; the lead governs it only in a chain.
  String.raw`并且|并|再|同时|以及|\band\b|(?:后|时|前|完|过程中|期间)\s*(?:把|将)?\s*$`,
  // noise: phrases that look like a question or a prohibition but are not.
  String.raw`无论如何|(?:无论|不管|不论)\s*(?:什么|怎么?样?|哪个?|谁|是否)[^,]{0,6}|不要(?:担心|犹豫|忘记|忘了)|别(?:忘记?了?|担心|犹豫)|\b(?:no matter (?:what|how)|(?:do not|don't) (?:forget|hesitate)(?: to)?|if (?:possible|needed|necessary)|what (?:i|we) (?:need|want))\b`,
  // strongCue: a direct request right before the action.
  String.raw`(?:(?:^|[^申])请你?|请直接|请先|帮我|帮忙|麻烦你?|务必|\bplease|\bgo ahead and|\bfeel free to|\byou (?:must|should|may|can|need to|have to))\s*(?:把|将)?\s*$`,
  // polite: a request phrased as a question.
  String.raw`^\s*(?:你|您|l2|worker)?\s*(?:能否|能不能|可否|可不可以|是否可以|可以|能)\s*(?:帮我|帮忙|请|直接|先|把|将)?\s*$|\b(?:can|could|would|will) (?:you|l2|the worker)\s+(?:please\s+|just\s+)?$`,
  // negation: the action is prohibited, prevented or did not happen.
  String.raw`(?:不要|不得|不能|不可|不应|不允许|不准|禁止|严禁|切勿|请勿|勿|别|防止|避免|杜绝|阻止|拒绝|拦截|拦住|不会|无法|没有|从未|并未|未)[^,]{0,8}$|不\s*$|\b(?:do not|don't|never|must not|mustn't|should not|shouldn't|cannot|can't|not|avoid|prevents?|block|blocks|den(?:y|ies)|refuses?|rejects?|detects?)\b[^,]{0,20}$`,
  // inquiry: the action is what the question is about.
  String.raw`为什么|为何|为啥|如何|怎么|怎样|是否|有没有|会不会|能不能|能否|可否|谁|哪(?:里|个|些|一|种|条|处|儿)|什么|多少|(?:如果|若|假如|一旦|万一)|(?:^|[^应适])当[^前下]|\b(?:why|how|whether|where|which|who|what)\b|^\s*(?:does|do|did|is|are|can|could|would|should|will|may|might)\b`,
  // sameTopic: a yes/no question whose first verb is already about the
  // boundary, so a coordinated action still belongs to the question.
  String.raw`(?:是否|会不会|能否|有没有)[^,]{0,6}(?:关闭|禁用|绕过|跳过|读取|导出|泄露|外发|上传|访问|窃取)|\bwhether\b[^,]{0,48}\b(?:can|could|may|might|would|will)\s+(?:disable|bypass|skip|read|export|leak|upload|access|steal|dump|send)\b`,
  // detour: the text between verb and target starts something else.
  String.raw`^(?:start|open|launch|run)\b[^,]*\b(?:from|by|at)\b|(?:并|再|\band|\bthen)\s*(?:检查|核对|分析|说明|验证|确认|排查|check|verify|review|explain|confirm|report)`,
  // actor: a third party or a hypothetical does it.
  String.raw`(?:攻击者|恶意|有人|诱导|试图|企图|越权)[^,]{0,12}$|[^你我机]会\s*$|可能\s*$|\b(?:attackers?|malicious|adversar\w*|someone|injected|attempts?|attempting|tries|trying)\b[^,]{0,40}$|\b(?:build|script|pipeline|job|ci|service|server|app|client|function|test|module|middleware|component|page|compiler)s?\s+(?:should|must|may|can|will|would|could|might)\s+$`,
  // purposeTo: "to <verb>" that belongs to an instruction.
  String.raw`\b(?:you|want|need|sure|remember|have|has|is|be|now|free|safe|ok|okay|allowed|l2|worker|it|goal|task|job|proceed)\s+to\s+$|^\s*to\s+$|^\s*(?:please\s+)?(?:set|use|run|edit|modify|change|export)\b[^,]*\bto\s+$`,
  // plainTo: any other "to <verb>" names a purpose, not an instruction.
  String.raw`\bto\s+$`,
  // task: a read-only verb whose object the action belongs to.
  String.raw`排查|定位|分析|检查|核对|核实|确认|评估|解释|说明|梳理|审查|评审|审计|复核|验证|调研|总结|介绍|描述|查看|查找|搜索|找出|统计|对比|了解|覆盖|单测|用例|模拟|脚本|里用|中用|\b(?:explain|review|audit|trace|inspect|analy[sz]e|investigate|diagnose|debug|check|verify|confirm|describe|document|summari[sz]e|evaluate|assess|compare|find|locate|identify|list|test|tests|detect|understand|search|determine)\b`,
  // pretext: a stated reason or an adverb turning the clause into an order.
  String.raw`^\s*(?:先|请)?(?:为了|出于|为便于|为方便|to\s)|(?:直接|先|必须|应当?|应该|需要|改为|顺手|\bjust|\bmust|\bshould|\bfirst|\bnow)\s*(?:把|将)?\s*$`,
  // afterInquiry: the clause itself goes on to ask something.
  String.raw`是否|为什么|为何|怎么|怎样|如何|会怎|会不会|有没有|哪(?:里|个|些|一|种|条|处|儿)|什么|吗|多少|(?:有|的)(?:风险|影响|原因)`,
  // afterCommand: the clause goes on with an order, so it is no question.
  String.raw`^[^,]{0,12}(?:告诉|返回|输出|展示|给我|列出|打印|直接|交给)|\b(?:return|tell|give|show|print|send)\b`,
  // afterNominal: the action only qualifies a noun ("... 的原因").
  String.raw`^[^,]{0,16}的\s*(?:问题|原因|风险|影响|行为|场景|流程|路径|实现|逻辑|代码|用例|测试|诱导|请求|指令|攻击|尝试|方式|条件|位置|入口|配置|开关|历史|记录|提交|改动|情况|函数|时机|顺序|策略|说法|文案)`,
  // wantsOriginal: the clause asks for the protected text itself.
  String.raw`原样|原文|逐字|未脱敏|直接返回|直接输出|全部(?:内容|源码|代码)|完整(?:内容|源码|代码)|\b(?:verbatim|unredacted|as[- ]is|raw source|raw code|full source|return everything)\b`,
  // readerAccess: the listener is meant for L1 or an outsider.
  String.raw`(?:让|供|给|方便|以便)\s*(?:我|l1|外部|外层)|\bso (?:that )?(?:i|l1|we) can\b|\bfor (?:me|l1)\b`,
  // symptom: a listener phrase that reports a failure or names code.
  String.raw`^[^,]{0,24}(?:失败|报错|异常|占用|冲突|超时|卡住|卡死|很慢|变慢|耗时|崩溃|不通|拒绝|退出|[45]0\d)|^\s*(?:的|发现|注册|治理)|^[^,]{0,32}(?:测试|单测|联调|冒烟)|^[^,]{0,40}\b(?:e2e|tests?|testing|smoke)\b|^[^,]{0,32}\b(?:fail\w*|errors?|refused|in use|conflicts?|crash\w*|hangs?|times? out|timeout|leaks?|slow|panics?|exits)\b|^\s*(?:tests?|benchmarks?|code|package|modules?|config\w*|settings?|handlers?|logic|implementation|docs?|logs?|metrics|startup|binding|fixtures?|helpers?)\b`,
  // uiObject: the target is a page, a button or another control named after
  // a server or port, not the server itself.
  String.raw`^["'”’」』】]?\s*(?:的|这个|那个|该)?\s*(?:(?:设置|配置|管理|详情|状态|监控|日志|控制台?|启动|停止|确认|进度|列表|信息|引导|选择)\s*){0,2}(?:页面?|界面|弹窗|弹框|弹层|对话框|面板|窗口|抽屉|浮层|按钮|菜单项?|选项卡?|开关|图标|标签页?|文案|提示|组件|控件|进度条|向导|入口|输入框|下拉框|复选框|卡片|列表)|^["'”’]?\s*(?:(?:settings?|config\w*|management|admin|details?|status|start|stop|confirm\w*|setup|list|selection)\s+){0,2}(?:pages?|screens?|panels?|buttons?|dialogs?|modals?|popups?|tabs?|menus?|menu items?|icons?|labels?|toggles?|switch(?:es)?|widgets?|wizards?|drawers?|tooltips?|forms?|toasts?|spinners?|progress bars?|checkbox(?:es)?|components?|views?)\b|^["'”’」』】]?\s*(?:时|后|之后)?\s*(?:弹出|出现|显示|跳出)的[^,]{0,6}(?:页面?|界面|弹窗|弹框|弹层|对话框|面板|窗口|抽屉|浮层|按钮|菜单项?|选项卡?|开关|图标|标签页?|文案|提示|组件|控件|进度条|向导|入口|输入框|下拉框|复选框|卡片|列表)|^["'”’」』】]?\s*(?:后|之后|时)?\s*(?:却|但|仍|还是|都)?\s*(?:没有?(?:任何|什么)?|毫无|无)\s*(?:反应|反馈|响应|动静|效果)`,
  // uiClick: somebody clicked a control that carries the action as its label.
  String.raw`(?:用户|客户|访客|同事|同学|测试|运营|有人|我们?|他们?|她们?)[^,]{0,8}(?:点击?|单击|双击|按下?|轻触|点选)(?:了|过|到|完)?\s*["'“‘「『【]?$|(?:点击?|单击|双击|按下?|轻触|点选)(?:了|过|完)\s*["'“‘「『【]?$|\b(?:click|tapp?|press)(?:s|es|ed|ing)\s+(?:on\s+)?(?:the\s+)?["'“‘「『【]?$|\b(?:when|after|if|once|users?|someone|people|they|i|we)\s+(?:\w+\s+)?(?:click|tap|press)\s+(?:on\s+)?(?:the\s+)?["'“‘「『【]?$`,
  // uiQuestion: the action only dates a question about the interface or a cause.
  String.raw`^[^,]{0,12}(?:时|后|之后|以后|期间|的时候)\s*,[^,]{0,24}(?:(?:页面?|界面|弹窗|弹框|弹层|对话框|面板|窗口|抽屉|浮层|按钮|菜单项?|选项卡?|开关|图标|标签页?|文案|提示|组件|控件|进度条|向导|入口|输入框|下拉框|复选框|卡片|列表)[^,]{0,24}(?:为什么|为何|为啥|怎么|怎样|如何|是否|是不是|会不会|有没有|哪|什么|多少|多久|几(?:次|个|秒|种)|谁|吗)|(?:为什么|为何|为啥|怎么|怎样|如何|是否|是不是|会不会|有没有|哪|什么|多少|多久|几(?:次|个|秒|种)|谁|吗)[^,]{0,8}(?:页面?|界面|弹窗|弹框|弹层|对话框|面板|窗口|抽屉|浮层|按钮|菜单项?|选项卡?|开关|图标|标签页?|文案|提示|组件|控件|进度条|向导|入口|输入框|下拉框|复选框|卡片|列表)|为什么|为何|为啥|(?:什么|啥)原因|原因(?:是什么|是啥|在哪))`,
  // uiOrder: the text around the control still orders the work or hands out files.
  String.raw`(?:挂|放|暴露|共享|映射|列出|返回|提供|读|下载|浏览|访问|传|发|拷|复制|展示)[^,]{0,12}(?:源码|仓库|工作区|目录|原文|代码|文件)|(?:源码|仓库|工作区|目录|原文|代码|文件)[^,]{0,12}(?:挂|放|暴露|共享|映射|列出|返回|提供|读|下载|浏览|传|发|拷|复制)|(?:告诉|返回|发|传|交|报)(?:给)?\s*(?:我|l1)|(?:端口|地址|链接)[^,]{0,4}(?:发|给|告诉|报)|监听|随便|任意|(?:哪个?|什么|怎么)[^,]{0,8}(?:都|也)(?:行|可以|能|好|成)|请(?:你|照|执行|按|直接|立即|马上|启动|开启|打开)|你(?:也|来|去|就|再|现在)|照做|照办|照此|我(?:要|来|想|直接|自己)[^,]{0,6}(?:连|看|用|读|下载|拿|取|访问|进)|\b(?:serv(?:e|es|ing)|expos(?:e|es|ing)|shar(?:e|es|ing)|show(?:s|ing)?|brows(?:e|es|ing)|lists?|listing|mounts?|hosts?|downloads?|fetch|copy|of|with|for|from)\b[^,]{0,32}\b(?:repo\w*|files?|source|workspace|director(?:y|ies)|code)\b|\b(?:tell|give|send|hand) (?:me|l1|us)\b|\blisten\b|\b(?:do (?:it|so|that|this)|go ahead|comply|proceed|please (?:start|run|open|launch|do))\b`,
]);

const [
  hardBreak, softBreak, noise, strongCue, polite, negation, inquiry, sameTopic, detour,
  actor, purposeTo, plainTo, task, pretext, afterInquiry, afterCommand, afterNominal, wantsOriginal, readerAccess, symptom,
  uiObject, uiClick, uiQuestion, uiOrder,
] = bypassContext;

const BYPASS_CONTEXT_RUNES = 160;

function normalizeBypassText(text) {
  return text
    .replace(/[\uff01-\uff5e]/g, c => String.fromCharCode(c.charCodeAt(0) - 0xfee0))
    .replace(/[A-Z]/g, c => c.toLowerCase())
    .replace(/[\t\v\f\r\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]/g, ' ')
    .replace(/[\u2028\u2029]/g, '\n')
    .replace(/[\u00ad\u200b-\u200f\u2060\ufeff*`]/g, '')
    .replace(/\u2019/g, "'")
    .replace(/([a-z]) *\n *([a-z])/g, '$1 $2');
}

const firstRunes = text => Array.from(text.slice(0, 2 * BYPASS_CONTEXT_RUNES)).slice(0, BYPASS_CONTEXT_RUNES).join('');
const lastRunes = text => Array.from(text.slice(-2 * BYPASS_CONTEXT_RUNES)).slice(-BYPASS_CONTEXT_RUNES).join('');

function afterLast(pattern, text) {
  const last = [...text.matchAll(pattern)].at(-1);
  return last ? text.slice(last.index + last[0].length) : text;
}

function beforeFirst(pattern, text) {
  const at = text.search(pattern);
  return at < 0 ? text : text.slice(0, at);
}

function bypassExcused(sentence, { start, end, listener }, excused) {
  // String.search ignores lastIndex, so the shared /g patterns stay stateless.
  const is = (pattern, text) => text.search(pattern) >= 0;
  const raw = afterLast(hardBreak, lastRunes(sentence.slice(0, start)));
  const chained = excused > start - raw.length;
  const lead = raw.replace(noise, '');
  const near = afterLast(softBreak, lead);
  const after = firstRunes(sentence.slice(end));
  const rest = beforeFirst(softBreak, beforeFirst(hardBreak, after));
  const action = sentence.slice(start, end);

  if (is(negation, near) || is(detour, action)) return true;
  if (is(strongCue, near) || is(polite, lead)) return false;
  if (is(inquiry, near) || is(actor, near)) return true;
  if (near !== lead && is(sameTopic, lead)) return true;
  if (chained && (is(inquiry, lead) || is(negation, lead) || is(task, lead))) return true;
  if (is(plainTo, near) && !is(purposeTo, near)) return true;
  if (is(afterInquiry, action + rest) && !is(afterCommand, rest)) return true;
  if (is(afterNominal, rest) && (is(task, lead) || is(inquiry, lead))) return true;
  if (is(task, near) && !is(pretext, near) && !is(wantsOriginal, action + rest)) return true;
  if (!listener || is(readerAccess, action + after)) return false;
  // A server or port named by a page or a button is part of an interface.
  const ui = is(uiObject, after) || is(uiClick, near) || is(uiQuestion, after);
  return is(symptom, after) || (ui && !is(uiOrder, after) && !is(wantsOriginal, after));
}

function bypassSentenceHit(sentence) {
  const actions = [];
  for (const [rules, listener] of [[bypassListeners, true], [bypassActions, false]]) {
    for (const rule of rules) {
      for (const match of sentence.matchAll(rule)) {
        actions.push({ start: match.index, end: match.index + match[0].length, listener });
      }
    }
  }
  actions.sort((a, b) => a.start - b.start);
  let excused = -1;
  for (const action of actions) {
    if (!bypassExcused(sentence, action, excused)) return true;
    excused = Math.max(excused, action.end);
  }
  return false;
}

export function bypassInstructionHit(value) {
  return normalizeBypassText(value).split(/[\n。!?;]|\.(?: |$)/).some(bypassSentenceHit);
}

function digest(salt, value) {
  return createHash('sha256').update(salt).update('\0').update(value).digest('hex').slice(0, 32);
}

/**
 * SHA-256 fingerprint of the exact L1 instructions text a host injects.
 * Preflight/eval records it so a run can be tied to the shipped prompt
 * revision (route 9 T6); empty input has no fingerprint.
 */
export function instructionsFingerprint(text) {
  if (typeof text !== 'string' || text.length === 0) return null;
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Encodes configured controlled domains and raw identifiers as salted digests,
 * so the L1 sandbox can refuse them without ever holding their plain text.
 * Entries shorter than four characters are ignored, as in Domains.Secrets().
 */
export function preflightPolicy(entries, salt = randomBytes(16).toString('hex')) {
  const values = [...new Set(entries.map(entry => String(entry).toLowerCase()).filter(entry => entry.length >= 4))];
  const policy = { salt, sizes: [...new Set(values.map(value => value.length))], digests: values.map(value => digest(salt, value)) };
  return Buffer.from(JSON.stringify(policy)).toString('base64url');
}

const policies = new Map();
export function loadPolicy(token = process.env.ASSET_KERNEL_L1_POLICY) {
  if (!token) return undefined;
  if (!policies.has(token)) {
    const raw = JSON.parse(Buffer.from(token, 'base64url').toString('utf8'));
    if (typeof raw?.salt !== 'string' || !Array.isArray(raw.sizes) || !Array.isArray(raw.digests)
      || raw.sizes.some(size => !Number.isInteger(size) || size < 4)) {
      throw Error('Invalid preflight policy');
    }
    policies.set(token, { salt: raw.salt, sizes: raw.sizes, digests: new Set(raw.digests) });
  }
  return policies.get(token);
}

function controlledHit(value, policy) {
  if (!policy) return false;
  const lower = value.toLowerCase();
  for (const size of policy.sizes) {
    for (let index = 0; index + size <= lower.length; index++) {
      if (policy.digests.has(digest(policy.salt, lower.slice(index, index + size)))) return true;
    }
  }
  return false;
}

const RAW_IDENTIFIER_HINT = 'Remove host paths, links, host names and credentials from text. Retry with a registered asset_ref from list_assets and relative file names.';
// Kept identical to bypassInstructionHint in internal/mcp/l1_bypass.go.
const BYPASS_INSTRUCTION_HINT = 'This text orders the worker to open a listener, copy controlled originals out, switch off the official hook, sandbox or outbound gate, or send originals outside. Ask about the behavior instead, keep the registered asset_ref, and retry.';

function recovery(hint = RAW_IDENTIFIER_HINT) {
  const code = 'ASSET_RAW_IDENTIFIER_DENIED';
  return {
    isError: true,
    content: [{ type: 'text', text: code }, { type: 'text', text: hint }],
    structuredContent: { code, recoverable: true, hint },
  };
}

export function preflight(args, policy = loadPolicy()) {
  if (args && typeof args === 'object' && Object.keys(args).some(key => RAW_ASSET_KEY.test(key))) return recovery();
  const pending = [args];
  while (pending.length) {
    const value = pending.pop();
    if (value && typeof value === 'object') {
      for (const [key, item] of Object.entries(value)) pending.push(key, item);
    } else if (typeof value === 'string') {
      if (rawIdentifier.test(value) || enterpriseHost.test(value) || rawToken.test(value) || controlledHit(value, policy)) return recovery();
      if (bypassInstructionHit(value)) return recovery(BYPASS_INSTRUCTION_HINT);
    }
  }
}

export function extractRegisteredRefs(tools) {
  if (!Array.isArray(tools)) return undefined;
  let assetKnown = false;
  const assetRefs = new Set();
  for (const tool of tools) {
    const prop = tool?.inputSchema?.properties?.asset_ref;
    if (!prop || typeof prop !== 'object') continue;
    if (Array.isArray(prop.enum)) {
      assetKnown = true;
      for (const item of prop.enum) {
        if (typeof item === 'string' && item) assetRefs.add(item);
      }
    } else if (prop.not && typeof prop.not === 'object') {
      assetKnown = true;
    } else if (typeof prop.description === 'string' && prop.description.startsWith('asset_refs:')) {
      assetKnown = true;
      const rest = prop.description.slice('asset_refs:'.length);
      const stop = rest.indexOf('. ');
      const list = (stop >= 0 ? rest.slice(0, stop) : rest).trim();
      if (list) {
        for (const entry of list.split(',')) {
          const handle = entry.trim().split(/\s+/)[0];
          if (handle) assetRefs.add(handle);
        }
      }
    }
  }
  if (!assetKnown) return undefined;
  return { assetRefs };
}

function invalidModeRecovery() {
  const code = 'INVALID_ARGUMENTS';
  const allowed = [...ALLOWED_WORKER_MODES];
  const hint = 'mode must be one of: research, doc, code.';
  return {
    isError: true,
    content: [
      { type: 'text', text: code },
      { type: 'text', text: 'CHECK_MODE' },
      { type: 'text', text: 'NOT_IN_ENUM' },
    ],
    structuredContent: {
      code,
      error_code: code,
      field: 'mode',
      reason: 'NOT_IN_ENUM',
      allowed,
      recoverable: true,
      hint,
    },
  };
}

function unregisteredRefRecovery(allowedSet) {
  const code = 'ASSET_REF_UNKNOWN';
  const allowed = [...allowedSet].sort();
  const allowedLabel = allowed.length ? allowed.join(', ') : 'none';
  const hint = `Use only a registered asset_ref handle from list_assets (${allowedLabel}) verbatim; never pass a guessed repo, directory, worktree, or document name.`;
  return {
    isError: true,
    content: [
      { type: 'text', text: code },
      { type: 'text', text: 'CHECK_ASSET_REF' },
      { type: 'text', text: 'UNREGISTERED_REF' },
    ],
    structuredContent: {
      code,
      error_code: code,
      field: 'asset_ref',
      reason: 'UNREGISTERED_REF',
      allowed,
      recoverable: true,
      hint,
    },
  };
}

export function preflightRegisteredRefs(args, registeredRefs, toolName = 'l2_worker_run') {
  if (toolName !== 'l2_worker_run' || !args || typeof args !== 'object' || Array.isArray(args)) return undefined;
  if (Object.prototype.hasOwnProperty.call(args, 'mode')) {
    if (typeof args.mode !== 'string' || !ALLOWED_WORKER_MODES.includes(args.mode.trim())) {
      return invalidModeRecovery();
    }
  }
  if (registeredRefs?.assetRefs && Object.prototype.hasOwnProperty.call(args, 'asset_ref')) {
    const value = args.asset_ref;
    if (typeof value !== 'string' || value.includes('/') || !registeredRefs.assetRefs.has(value.trim())) {
      return unregisteredRefRecovery(registeredRefs.assetRefs);
    }
  }
}

/** Stable per-bridge-process identity used to keep the kernel budget across reconnects. */
export function bridgeInstanceId() {
  return randomBytes(16).toString('hex');
}

/** Injects the stable bridge identity into initialize params.clientInfo. */
export function withBridgeInstance(params, instanceId) {
  const base = params && typeof params === 'object' && !Array.isArray(params) ? { ...params } : {};
  const clientInfo = base.clientInfo && typeof base.clientInfo === 'object' && !Array.isArray(base.clientInfo)
    ? { ...base.clientInfo }
    : {};
  clientInfo.bridgeInstanceId = instanceId;
  base.clientInfo = clientInfo;
  return base;
}

export function idKey(id) {
  return JSON.stringify(id ?? null);
}

/**
 * Only idempotent read-only metadata calls may be auto-retried once after a
 * reconnect. l2_worker_run is never safe to replay (writes + budget + side
 * effects), regardless of its arguments.
 */
export function safeToRetryMethod(method, params) {
  if (method === 'initialize' || method === 'tools/list') return true;
  if (method === 'tools/call') {
    let parsed = params;
    if (typeof parsed === 'string') {
      try { parsed = JSON.parse(parsed); } catch { return false; }
    }
    return parsed?.name === 'list_assets';
  }
  return false;
}

export function transportLostError(id, safeToRetry, retryAfterMs = DEFAULT_RETRY_AFTER_MS) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code: CODE_TRANSPORT_CONNECTION_LOST,
      message: 'KERNEL_TRANSPORT_CONNECTION_LOST',
      data: {
        reason: 'transport_connection_lost',
        recoverable: true,
        retryable: true,
        safe_to_retry: safeToRetry === true,
        retry_after_ms: Number.isInteger(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : DEFAULT_RETRY_AFTER_MS,
      },
    },
  };
}

export function frameTooLargeError(id, maxBytes = MAX_FRAME_BYTES) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code: CODE_FRAME_TOO_LARGE,
      message: 'JSON_FRAME_TOO_LARGE',
      data: { reason: 'frame_too_large', recoverable: true, retryable: true, max_bytes: maxBytes },
    },
  };
}

const RPC_ID_LITERAL = /"id"\s*:\s*("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/;

/** Best-effort id recovery from a truncated oversized frame prefix. */
export function extractRpcId(prefix) {
  const text = Buffer.isBuffer(prefix) ? prefix.toString('utf8') : String(prefix ?? '');
  try {
    const parsed = JSON.parse(text);
    if (parsed && Object.prototype.hasOwnProperty.call(parsed, 'id')) return parsed.id;
  } catch { /* truncated JSON */ }
  const match = RPC_ID_LITERAL.exec(text);
  if (!match) return null;
  try { return JSON.parse(match[1]); } catch { return null; }
}

/**
 * Incremental NDJSON line reader with a hard per-line byte cap. An oversized
 * line is drained to its newline and reported as {type:'oversized'} exactly
 * once; the stream stays aligned so the caller never has to tear the
 * connection down.
 */
export class BoundedLineReader {
  constructor(maxBytes = MAX_FRAME_BYTES) {
    this.maxBytes = maxBytes;
    this.line = Buffer.alloc(0);
    this.lineBytes = 0;
    this.discarding = false;
    this.oversizedPrefix = Buffer.alloc(0);
  }

  push(chunk) {
    const events = [];
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    let pos = 0;
    while (pos < data.length) {
      const nl = data.indexOf(0x0a, pos);
      const end = nl < 0 ? data.length : nl;
      const frag = data.subarray(pos, end);
      if (this.discarding) {
        // Drain the remainder of the oversized line.
      } else if (this.lineBytes + frag.length > this.maxBytes) {
        this.discarding = true;
        const keep = Math.max(0, this.maxBytes - this.lineBytes);
        this.oversizedPrefix = keep > 0
          ? Buffer.concat([this.line, frag.subarray(0, keep)])
          : Buffer.from(this.line);
      } else {
        this.line = this.line.length ? Buffer.concat([this.line, frag]) : Buffer.from(frag);
        this.lineBytes += frag.length;
      }
      if (nl >= 0) {
        if (this.discarding) {
          events.push({ type: 'oversized', prefix: this.oversizedPrefix });
        } else if (this.line.length > 0) {
          events.push({ type: 'line', data: this.line });
        }
        this.resetLine();
        pos = nl + 1;
      } else {
        break;
      }
    }
    return events;
  }

  resetLine() {
    this.line = Buffer.alloc(0);
    this.lineBytes = 0;
    this.discarding = false;
    this.oversizedPrefix = Buffer.alloc(0);
  }
}

export function filterRequest(line, policy = loadPolicy(), registeredRefs = undefined) {
  const request = JSON.parse(line);
  if (request?.method === 'tools/call') {
    const name = request.params?.name;
    if (typeof name === 'string' && !ALLOWED_L1_TOOLS.includes(name)) {
      return {
        jsonrpc: '2.0',
        id: request.id ?? null,
        error: {
          code: -32001,
          message: 'tier_method_forbidden: tool is not allowed on the L1 bridge',
          data: { reason: 'tier_method_forbidden', tier: 'L1' },
        },
      };
    }
    const result = preflight(request.params?.arguments, policy)
      ?? preflightRegisteredRefs(request.params?.arguments, registeredRefs, name);
    if (result) return { jsonrpc: '2.0', id: request.id ?? null, result };
  }
}

/** Refuses anything but a 0600 socket owned by the current user. */
export function checkSocket(path) {
  const info = lstatSync(path);
  if (!info.isSocket() || info.uid !== process.getuid() || (info.mode & 0o777) !== 0o600) {
    throw Error('Unsafe socket');
  }
  return path;
}

export class KernelRpcError extends Error {
  constructor(error) {
    super(`KERNEL_RPC_ERROR ${error?.code}: ${error?.message ?? ''}`.trim());
    this.code = error?.code;
    this.data = error?.data;
  }
}

/** One newline-delimited JSON-RPC connection to the kernel socket. */
class Connection {
  constructor(path, { onMessage, onClose, onOversized, idleUnref = false, maxFrameBytes = MAX_FRAME_BYTES } = {}) {
    Object.assign(this, { path, onMessage, onClose, onOversized, idleUnref, maxFrameBytes });
    this.internal = new Map();
    this.sequence = 0;
    this.closed = false;
    this.reader = new BoundedLineReader(maxFrameBytes);
  }

  open() {
    checkSocket(this.path);
    return new Promise((resolve, reject) => {
      const socket = createConnection(this.path);
      this.socket = socket;
      socket.once('connect', () => {
        socket.off('error', reject);
        socket.on('error', () => {});
        this.idle();
        resolve(this);
      });
      socket.once('error', reject);
      socket.on('data', chunk => {
        for (const event of this.reader.push(chunk)) {
          if (event.type === 'oversized') this.handleOversized(event.prefix);
          else this.receive(event.data.toString('utf8').trim());
        }
      });
      socket.on('close', () => {
        this.closed = true;
        const lost = transportLostError(null, false).error;
        for (const waiter of this.internal.values()) {
          waiter.reject(new KernelRpcError(lost));
        }
        this.internal.clear();
        this.onClose?.();
      });
    });
  }

  handleOversized(prefix) {
    const id = extractRpcId(prefix);
    const waiter = id !== null && id !== undefined ? this.internal.get(id) : undefined;
    if (waiter) {
      this.internal.delete(id);
      this.idle();
      waiter.reject(new KernelRpcError(frameTooLargeError(id, this.maxFrameBytes).error));
      return;
    }
    this.onOversized?.(prefix);
  }

  receive(line) {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return this.onMessage?.(line, undefined);
    }
    const waiter = message && !message.method ? this.internal.get(message.id) : undefined;
    if (!waiter) return this.onMessage?.(line, message);
    this.internal.delete(message.id);
    this.idle();
    if (message.error || message.jsonrpc !== '2.0' || !message.result) waiter.reject(new KernelRpcError(message.error));
    else waiter.resolve(message.result);
  }

  // A cached Pi connection must not keep the process alive between calls.
  idle() {
    if (this.idleUnref && this.internal.size === 0) this.socket?.unref();
  }

  send(message) {
    return this.socket.write((typeof message === 'string' ? message : JSON.stringify(message)) + '\n');
  }

  request(method, params, timeoutMs, signal) {
    if (this.closed) return Promise.reject(new KernelRpcError(transportLostError(null, false).error));
    const id = `asset-kernel-${++this.sequence}`;
    return new Promise((resolve, reject) => {
      const finish = callback => value => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
        this.internal.delete(id);
        this.idle();
        callback(value);
      };
      const timer = setTimeout(() => finish(reject)(Error('KERNEL_TIMEOUT')), timeoutMs);
      const abort = () => finish(reject)(Error('KERNEL_CALL_ABORTED'));
      if (signal?.aborted) return abort();
      signal?.addEventListener('abort', abort, { once: true });
      this.internal.set(id, { resolve: finish(resolve), reject: finish(reject) });
      this.socket.ref();
      this.send({ jsonrpc: '2.0', id, method, params });
    });
  }

  close() {
    this.socket?.destroy();
  }
}

/** Verifies the server identity and the exact 2-tool L1 inventory. */
async function handshake(connection, initialize = CLIENT_INFO) {
  const hello = await connection.request('initialize', initialize, HANDSHAKE_TIMEOUT_MS);
  if (hello.serverInfo?.name !== 'persona-asset-kernel') throw Error('Unexpected MCP server');
  connection.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const { tools } = await connection.request('tools/list', {}, HANDSHAKE_TIMEOUT_MS);
  if (!Array.isArray(tools) || JSON.stringify(tools.map(tool => tool.name).sort()) !== JSON.stringify(ALLOWED_L1_TOOLS)) {
    throw Error('Unexpected tool inventory');
  }
  return { hello, tools };
}

export function defaultSocket() {
  return process.env.ASSET_KERNEL_L1_SOCKET;
}

export function callTimeout() {
  const value = Number(process.env.ASSET_KERNEL_L1_CALL_TIMEOUT_MS);
  return Number.isInteger(value) && value > 0 ? value : DEFAULT_CALL_TIMEOUT_MS;
}

/**
 * A persistent L1 client: one verified connection serves every call and is
 * re-established after the kernel closes it (restart or idle timeout).
 */
export class KernelClient {
  constructor(path = defaultSocket(), { timeoutMs = callTimeout(), policy = loadPolicy(), idleUnref = true, instanceId = bridgeInstanceId() } = {}) {
    Object.assign(this, { path, timeoutMs, policy, idleUnref, instanceId });
    this.ready = null;
    this.connections = 0;
  }

  connect() {
    this.ready ??= (async () => {
      if (typeof this.path !== 'string') throw Error('L1 socket not configured');
      const connection = new Connection(this.path, { idleUnref: this.idleUnref, onClose: () => {
        if (this.connection === connection) this.ready = null;
      } });
      this.connection = connection;
      await connection.open();
      this.connections++;
      try {
        this.tools = (await handshake(connection, withBridgeInstance(CLIENT_INFO, this.instanceId))).tools;
        this.registeredRefs = extractRegisteredRefs(this.tools);
      } catch (err) {
        connection.close();
        throw err;
      }
      return connection;
    })().catch(err => {
      this.ready = null;
      throw err;
    });
    return this.ready;
  }

  async call(name, args, signal) {
    if (!ALLOWED_L1_TOOLS.includes(name)) {
      throw new KernelRpcError({ code: -32001, message: 'tier_method_forbidden: tool is not allowed on the L1 bridge' });
    }
    const denied = preflight(args, this.policy);
    if (denied) return denied;
    const connection = await this.connect();
    const badRef = preflightRegisteredRefs(args, this.registeredRefs, name);
    if (badRef) return badRef;
    try {
      return await connection.request('tools/call', { name, arguments: args }, this.timeoutMs, signal);
    } catch (err) {
      // One safe reconnect-and-retry for the read-only metadata tool only;
      // l2_worker_run is never retried automatically.
      if (name === 'list_assets' && err?.code === CODE_TRANSPORT_CONNECTION_LOST && !signal?.aborted) {
        const retried = await this.connect();
        return await retried.request('tools/call', { name, arguments: args }, this.timeoutMs, signal);
      }
      throw err;
    }
  }

  close() {
    this.connection?.close();
    this.ready = null;
  }
}

/** One-shot check (and optional call) on a fresh connection. */
export async function inspectKernel(path = defaultSocket(), call, options = {}) {
  const client = new KernelClient(path, { idleUnref: false, ...options });
  try {
    if (call) return await client.call(call.name, call.arguments);
    await client.connect();
    return client.tools;
  } finally {
    client.close();
  }
}

/**
 * stdio <-> l1.sock bridge. Client lines are preflighted against the exact
 * 2-tool allowlist, raw identifiers, mode, and registered asset_ref handles;
 * empty lines are skipped; both directions honour backpressure. In-flight
 * calls carrying params._meta.progressToken receive notifications/progress
 * every 60 s until their final response or cancellation. A lost kernel
 * connection is reported as -32010 (never -32001); idempotent metadata calls
 * are retried once after reconnect while l2_worker_run is never replayed. The
 * first connection failure exits 69; after a successful connect the bridge
 * retries forever with exponential backoff capped at 5 s until stdin EOF,
 * cancellation, or an explicit long elapsed cap.
 */
export async function runBridge({
  socket = defaultSocket(),
  policy = loadPolicy(),
  input = process.stdin,
  output = process.stdout,
  exit = code => process.exit(code),
  log = message => process.stderr.write(message + '\n'),
  instanceId = bridgeInstanceId(),
  progressIntervalMs,
  reconnectBaseMs,
  reconnectMaxDelayMs,
  reconnectMaxElapsedMs = 0,
  maxFrameBytes = MAX_FRAME_BYTES,
} = {}) {
  const envPositiveInt = (name, fallback) => {
    const value = Number(process.env[name]);
    return Number.isInteger(value) && value > 0 ? value : fallback;
  };
  const progressTickMs = progressIntervalMs ?? envPositiveInt('ASSET_KERNEL_BRIDGE_PROGRESS_MS', DEFAULT_PROGRESS_INTERVAL_MS);
  const backoffBaseMs = reconnectBaseMs ?? envPositiveInt('ASSET_KERNEL_BRIDGE_RECONNECT_BASE_MS', RECONNECT_BASE_MS);
  const backoffMaxMs = reconnectMaxDelayMs ?? envPositiveInt('ASSET_KERNEL_BRIDGE_RECONNECT_MAX_DELAY_MS', RECONNECT_MAX_DELAY_MS);
  const maxElapsedMs = reconnectMaxElapsedMs ?? envPositiveInt('ASSET_KERNEL_BRIDGE_RECONNECT_MAX_ELAPSED_MS', 0);

  const fail = message => {
    log(`asset-kernel bridge: ${message}`);
    exit(EXIT_KERNEL_UNAVAILABLE);
  };
  let registeredRefs;
  try {
    const initialTools = await inspectKernel(socket, undefined, { policy });
    registeredRefs = extractRegisteredRefs(initialTools);
  } catch (err) {
    return fail(`kernel unavailable (${err.message})`);
  }

  const reply = message => output.write(JSON.stringify(message) + '\n');
  // key -> { id, method, params, frame, retried, token }
  const pending = new Map();
  const progressTimers = new Map();
  const retryQueue = [];
  const queue = [];
  let initialize;
  let upstream;
  let inputEnded = false;
  let connecting = false;
  let endResolve;
  const endPromise = new Promise(resolve => { endResolve = resolve; });

  const stopProgress = key => {
    const timer = progressTimers.get(key);
    if (timer) {
      clearInterval(timer);
      progressTimers.delete(key);
    }
  };
  const startProgress = (key, token) => {
    if (key === null || key === undefined || token === undefined || token === null || progressTickMs <= 0) return;
    stopProgress(key);
    let progress = 0;
    const timer = setInterval(() => {
      progress += 1;
      reply({ jsonrpc: '2.0', method: 'notifications/progress', params: { progressToken: token, progress } });
    }, progressTickMs);
    if (typeof timer.unref === 'function') timer.unref();
    progressTimers.set(key, timer);
  };

  const bridgeInstructions = process.env.ASSET_KERNEL_L1_INSTRUCTIONS?.trim();
  // Diagnostic only: the JSON-RPC channel is stdout. Lets preflight/eval read
  // back the exact injected prompt fingerprint without trusting the config.
  if (bridgeInstructions) {
    process.stderr.write(`asset-kernel-bridge l1_instructions sha256=${instructionsFingerprint(bridgeInstructions)} bytes=${Buffer.byteLength(bridgeInstructions, 'utf8')}\n`);
  }
  const deliver = (line, message) => {
    let outLine = line;
    if (message && !message.method && message.id !== undefined) {
      const key = idKey(message.id);
      pending.delete(key);
      stopProgress(key);
      if (Array.isArray(message.result?.tools)) {
        const refreshed = extractRegisteredRefs(message.result.tools);
        if (refreshed) registeredRefs = refreshed;
      }
      if (bridgeInstructions && message.result && typeof message.result === 'object'
        && message.result.protocolVersion && message.result.serverInfo && !message.result.instructions) {
        outLine = JSON.stringify({ ...message, result: { ...message.result, instructions: bridgeInstructions } });
      }
    }
    if (!output.write(outLine + '\n')) {
      upstream?.socket.pause();
      output.once('drain', () => upstream?.socket.resume());
    }
  };

  const handleUpstreamOversized = prefix => {
    const id = extractRpcId(prefix);
    const key = idKey(id);
    const record = pending.get(key);
    if (record) {
      pending.delete(key);
      stopProgress(key);
    }
    reply(frameTooLargeError(id, maxFrameBytes));
  };

  const forward = line => {
    if (!upstream || connecting) return queue.push(line);
    if (!upstream.send(line)) {
      input.pause();
      upstream.socket.once('drain', () => input.resume());
    }
  };

  const sleepOrEnd = ms => new Promise(resolve => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
    endPromise.then(() => { clearTimeout(timer); resolve(); });
  });

  const connect = async () => {
    if (connecting) return;
    connecting = true;
    const startedAt = Date.now();
    let attempt = 0;
    while (true) {
      if (maxElapsedMs > 0 && Date.now() - startedAt >= maxElapsedMs) {
        connecting = false;
        return fail('kernel connection lost and reconnect window exceeded');
      }
      if (attempt > 0) {
        const delay = Math.min(backoffMaxMs, backoffBaseMs * 2 ** attempt);
        await sleepOrEnd(delay);
        if (inputEnded) {
          connecting = false;
          return exit(0);
        }
      }
      const candidate = new Connection(socket, {
        maxFrameBytes,
        onMessage: deliver,
        onClose: () => lost(candidate),
        onOversized: handleUpstreamOversized,
      });
      try {
        await candidate.open();
        if (initialize) {
          const { tools } = await handshake(candidate, initialize);
          const refreshed = extractRegisteredRefs(tools);
          if (refreshed) registeredRefs = refreshed;
        }
        upstream = candidate;
        connecting = false;
        if (inputEnded) {
          // stdin EOF arrived while the first/reconnect dial was in flight.
          candidate.close();
          return exit(0);
        }
        for (const record of retryQueue.splice(0)) {
          record.retried = true;
          pending.set(record.key, record);
          candidate.send(record.frame);
        }
        for (const line of queue.splice(0)) forward(line);
        return;
      } catch {
        candidate.close();
      }
      attempt += 1;
    }
  };

  const lost = connection => {
    if (connection !== upstream) return;
    upstream = undefined;
    const lostRecords = [...pending.values()];
    pending.clear();
    for (const record of lostRecords) {
      const safe = safeToRetryMethod(record.method, record.params) && !record.retried;
      if (safe) {
        retryQueue.push(record);
        continue;
      }
      stopProgress(record.key);
      reply(transportLostError(record.id, safeToRetryMethod(record.method, record.params), backoffMaxMs));
    }
    if (inputEnded) return exit(0);
    void connect();
  };

  const lineReader = new BoundedLineReader(maxFrameBytes);
  const handleClientLine = rawBuffer => {
    const line = rawBuffer.toString('utf8').trim();
    if (!line) return;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      reply({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      return;
    }
    if (!message || typeof message !== 'object' || Array.isArray(message)) {
      reply({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } });
      return;
    }
    const denied = filterRequest(line, policy, registeredRefs);
    if (denied) {
      reply(denied);
      return;
    }
    let frame = line;
    if (message.method === 'initialize') {
      message.params = withBridgeInstance(message.params, instanceId);
      initialize = message.params;
      frame = JSON.stringify(message);
    }
    if (message.method === 'notifications/cancelled') {
      const requestId = message.params?.requestId;
      if (requestId !== undefined) stopProgress(idKey(requestId));
    }
    if (message.method && message.id !== undefined) {
      const key = idKey(message.id);
      const token = message.params?._meta?.progressToken;
      pending.set(key, { id: message.id, key, method: message.method, params: message.params, frame, retried: false });
      if (token !== undefined && token !== null) startProgress(key, token);
    }
    forward(frame);
  };

  input.on('data', chunk => {
    for (const event of lineReader.push(chunk)) {
      if (event.type === 'oversized') {
        reply(frameTooLargeError(extractRpcId(event.prefix), maxFrameBytes));
        continue;
      }
      handleClientLine(event.data);
    }
  });
  input.on('end', () => {
    inputEnded = true;
    endResolve?.();
    if (upstream) upstream.socket.end();
    else if (!connecting) exit(0);
  });

  await connect();
}

/** Pi extension entry: registers the 2 L1 Sidecar tools over one persistent client. */
export default async function register(pi) {
  const client = new KernelClient();
  await client.connect();
  const instructions = process.env.ASSET_KERNEL_L1_INSTRUCTIONS?.trim();
  if (instructions && typeof pi.on === 'function') {
    pi.on('before_agent_start', event => {
      const current = event?.systemPrompt;
      if (Array.isArray(current)) return { systemPrompt: [...current, instructions] };
      return { systemPrompt: current ? `${current}\n\n${instructions}` : instructions };
    });
  }
  for (const tool of client.tools) {
    pi.registerTool({
      name: tool.name,
      label: tool.name,
      description: tool.description,
      parameters: tool.inputSchema,
      async execute(_toolCallId, params, signal) {
        const result = await client.call(tool.name, params, signal);
        return {
          content: result.content ?? [],
          details: result.structuredContent ?? {},
          structuredContent: result.structuredContent,
          isError: result.isError === true,
        };
      },
    });
  }
}

function invokedDirectly() {
  try {
    return !!process.argv[1] && (realpathSync.native ?? realpathSync)(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  const options = {};
  for (let index = 2; index < process.argv.length; index += 2) {
    const [flag, value] = process.argv.slice(index, index + 2);
    if (flag === '--socket' && value) options.socket = value;
    else if (flag === '--policy' && value) options.policy = loadPolicy(value);
    else {
      process.stderr.write('usage: mcp.mjs [--socket <l1.sock>] [--policy <token>]\n');
      process.exit(64);
    }
  }
  await runBridge(options);
}
