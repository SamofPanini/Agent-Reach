# 维护

更新失败、浏览器起不来、渠道报错或用户要卸载时读这份。

- 更新：这是加固 fork，`agent-reach update` **不会**把自己升级或换成上游版本；它只同步已加渠道的工具，并刷新已安装的 skill（已装 skill 目录里的本地修改会被覆盖；没装过 skill 的目录不会被写入，`skill unlink` 过的目录也不会再写）。`agent-reach update --sync-only` 做同样的同步但不查上游版本；`agent-reach update --check` 只查上游有没有新版本。查到上游新版本时告诉用户：fork 需要维护者合并后手动安装新版，`update` 本身不会完成升级。只在用户同意后执行。
- 状态：`agent-reach doctor --text` 读本地状态，不联网；`agent-reach check <渠道> --text` 联网实测一次（`--search` 只测搜索/职位）。安装成功不等于实测通过。
- 浏览器：`agent-reach browser status` 看状态，`browser setup` 准备内核和扩展，`browser stop` 关闭；CloakBrowser 下载失败后修好网络可 `browser setup --retry-cloak`。
- 分清失败环节：依赖下载、浏览器连接、登录、网页加载、平台限流各是各的；网络超时不要说成登录失效。
- 上游工具出错：记下错误和版本，用户同意后 `agent-reach update` 一次（同步工具版本，不换 Agent Reach 本体）；不改上游工具的安装文件，不循环重试。
- `PLATFORM_BLOCKED`、`RATE_LIMITED`、`NEED_LOGIN`、`BUSY` 停止本次尝试，等用户处理后再继续，不反复开窗。
- 密钥和代理：`agent-reach configure groq-key | openai-key | proxy | github-token`，值由用户本人提供。
- 端口冲突（`Port <n> belongs to an unmanaged browser`）：别的程序占了专用浏览器端口（默认 9222）。不要关掉用户的那个程序；用户同意后 `agent-reach configure browser-port <空闲端口>`。
- 卸载：先 `agent-reach uninstall --dry-run` 给用户看范围，确认后 `agent-reach uninstall`。只删 Reach 自己装的东西，用户的其他文件和浏览器保留。
