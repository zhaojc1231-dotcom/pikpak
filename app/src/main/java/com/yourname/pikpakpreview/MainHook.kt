package com.yourname.pikpakpreview

import android.os.Handler
import android.os.Looper
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage

/**
 * PikPak 预览限制解除模块（LSPosed）
 * 目标 APK：PikPak 2.5.1，包名 com.pikcloud.pikpak
 *
 * 逆向分析结论（apktool smali 定位）：
 *
 * 限制链路 A —— UI 层（倒计时文案）：
 *   VideoFragment.E1()I = min(getAnonymousPlaySeconds(), getAnonymousPlayRange() * 总时长)
 *   E1 返回值用于"试看剩余 xx"倒计时（×1000 → D1 → l1 显示）。
 *
 * 限制链路 B —— 数据源/控制器层（竖线 + 超时暂停，实测主路径）：
 *   VideoFragment.x2() 把限制写入播放数据源：
 *     setAllowPlaySecond(getAnonymousPlaySeconds())   // 试看 300 秒
 *     setAllowPlayRange(getAnonymousPlayRange())      // 试看 0.083 比例
 *   VodPlayerController 读 getAllowPlaySecond()/getAllowPlayRange()
 *   做进度条竖线定位与超限暂停判断（VodPlayerController.smali 1562-1634/8651 行）。
 *
 * 关键语义（条件覆盖的依据）：
 *   - XLPlayerDataSource 默认值 allowPlaySecond=-1 / allowPlayRange=-1.0 表示"无限制"；
 *   - 非试看视频 E1 返回 0、anonymousPlaySeconds=0 表示"不处于试看"。
 *   若无条件覆盖，正常视频会被误判进试看分支导致播放报错——
 *   因此所有 hook 仅在原值 > 0（确实存在试看限制）时才放大取值，
 *   原值 <= 0（无限制哨兵）一律原样保留。
 *
   * 第二阶段（片尾吞错+换链兜底）：实测报错时间≈视频时长——播到片尾时内核报
 * errorId=10（数据播完的误报）；换链重开仍从片尾继续 → 立即又错 → 死循环。
 * 处理：$2.onVideoControlOriginError 入口处——片尾（pos≥95%duration）或
 * 累计换链≥3 次 → 吞掉错误（不弹错不换链）；非片尾的中途耗尽 → 放行走
 * needChangePlayUrl 恒真换链续数据（配合换链前重置 errorVideoRetryCount）。
 */
class MainHook : IXposedHookLoadPackage {

    private companion object {
        /** 试看秒数解锁值：86400 秒（1 天），仅在原值 > 0 时替换 */
        const val UNLOCK_SECONDS = 86400L

        /**
         * 试看比例解锁值，仅在原值 > 0 时替换。
         * 必须严格小于 1.0：VodPlayerController.getAllowPlayRangeMil() 要求
         * allowPlayRange < 1.0 才计算 range×总时长，否则返回 0——
         * 返回 0 会让 processSeekProgressChange 拦截一切进度变化
         * （position > 0 即 return），导致开播检查接口失败（播放失败 10）。
         * 0.999999 × 总时长 ≈ 总时长：竖线推至末尾且边界条件成立。
         */
                const val UNLOCK_RANGE = 0.999999

                /** 会话内累计换链次数——片尾吞错兜底：换链超阈值后吞掉错误终止循环 */
        @Volatile private var changeLinkCount = 0

        /**
         * 吞错触发完成的标志——playNextOnComplete hook 消费它拦自动连播。
         * 正常播完（未经过 swallow）标志为 false，连播不受影响；
         * 新播放请求（诊断1 entry）时复位，防止残留误拦。
         */
        @Volatile private var swallowCompletion = false

        /** 卡住检测：最后一次取到的 XPan 控制器，watchdog 靠它取播放器位置 */
        @Volatile private var lastXpan: Any? = null
        @Volatile private var lastPos = -1
        @Volatile private var lastPosTime = 0L
        /** 同一卡住位置上已强制换链的次数，位置前进后清零 */
        @Volatile private var stallLinkCount = 0
        @Volatile private var watchdogStarted = false
    }

    /**
     * 根因：三分之二处卡加载、零网速时，现有的恢复全是被动的——
     * 只有内核报 onVideoControlOriginError / needChangePlayUrl 时才换链。
     * 预览数据在服务端就截断时，播放器不会报错，只会一直 buffering 等
     * 永远不会来的数据，所以换链永远不触发。
     * 修复：watchdog 每 3 秒看一次位置，同一位置 10 秒不动、且不在片尾
     * （<95%），就主动重置换链标志并强制换链；3 次还不动就回退 5 秒重播。
     */
    private fun startWatchdog() {
        if (watchdogStarted) return
        watchdogStarted = true
        val handler = Handler(Looper.getMainLooper())
        val task = object : Runnable {
            override fun run() {
                try { checkStall() } catch (t: Throwable) {
                    log("DIAG watchdog err: $t")
                } finally {
                    handler.postDelayed(this, 3000L)
                }
            }
        }
        handler.postDelayed(task, 3000L)
        log("DIAG watchdog started")
    }

    private fun checkStall() {
        val xpan = lastXpan ?: return
        val player = try {
            XposedHelpers.callMethod(xpan, "getMediaPlayer")
        } catch (t: Throwable) { null } ?: return
        val pos = try {
            XposedHelpers.callMethod(player, "getPosition") as? Int
        } catch (t: Throwable) { null } ?: return
        val dur = try {
            XposedHelpers.callMethod(player, "getDuration") as? Int
        } catch (t: Throwable) { null } ?: return
        if (dur <= 0 || pos <= 0) return
        val now = System.currentTimeMillis()
        if (pos != lastPos) {
            lastPos = pos
            lastPosTime = now
            stallLinkCount = 0
            return
        }
        // 同一位置停留未满 10 秒，或已到片尾（>=95%，走原有吞错逻辑），不管
        if (now - lastPosTime < 10000L) return
        if (pos >= dur * 95 / 100) return
        log("DIAG stall: pos=$pos dur=$dur stuck=${now - lastPosTime}ms stallLinks=$stallLinkCount")
        if (stallLinkCount >= 3) {
            // 换链 3 次还卡：最后兜底，回退 5 秒重播，避免无限换链
            try {
                XposedHelpers.callMethod(player, "seekTo", (pos - 5000).coerceAtLeast(0))
                log("DIAG stall: seek back 5s")
            } catch (t: Throwable) {
                log("DIAG stall seek err: $t")
            }
            lastPosTime = now
            return
        }
        stallLinkCount++
        try {
            XposedHelpers.setIntField(xpan, "errorVideoRetryCount", 0)
            // 关键：mHasChangeOrigin 是一次性的，不清零第二次换链会被拒
            XposedHelpers.setBooleanField(xpan, "mHasChangeOrigin", false)
        } catch (t: Throwable) {
            log("DIAG stall reset err: $t")
        }
        try {
            XposedHelpers.callMethod(xpan, "checkStartChangeContentLink", true)
            changeLinkCount++
            log("DIAG stall: force change-link #$stallLinkCount")
        } catch (t: Throwable) {
            log("DIAG stall change-link err: $t")
        }
        lastPosTime = now
    }

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        if (lpparam.packageName != "com.pikcloud.pikpak") return

        // ===== 链路 A：UI 层（倒计时文案）=====
        // E1：原值 >0 = 处于试看（300）→ 放大；原值 <=0 = 非试看（0）→ 保持
        hookMethod(lpparam,
            "com.pikcloud.vodplayer.vodmix.holder.VideoFragment", "E1") { param ->
            val v = param.result as? Int ?: return@hookMethod
            if (v > 0) param.result = UNLOCK_SECONDS.toInt()
        }

        // ===== 链路 A/B 源头：XFile 试看字段 =====
        hookMethod(lpparam,
            "com.pikcloud.xpan.export.xpan.bean.XFile", "getAnonymousPlaySeconds") { param ->
            val v = param.result as? Int ?: return@hookMethod
            if (v > 0) param.result = UNLOCK_SECONDS.toInt()
        }

        hookMethod(lpparam,
            "com.pikcloud.xpan.export.xpan.bean.XFile", "getAnonymousPlayRange") { param ->
            val v = param.result as? Double ?: return@hookMethod
            if (v > 0) param.result = UNLOCK_RANGE
        }

        // ===== 链路 B 读取端：controller 取值处 =====
        // 原值 >0 = 试看限制生效中 → 放大；原值 <=0（-1/0 哨兵）= 无限制 → 保持
        hookMethod(lpparam,
            "com.pikcloud.downloadlib.export.player.vodnew.player.datasource.XLPlayerDataSource",
            "getAllowPlaySecond") { param ->
            val v = param.result as? Long ?: return@hookMethod
            if (v > 0) param.result = UNLOCK_SECONDS
        }

                hookMethod(lpparam,
            "com.pikcloud.downloadlib.export.player.vodnew.player.datasource.XLPlayerDataSource",
            "getAllowPlayRange") { param ->
            val v = param.result as? Double ?: return@hookMethod
            if (v > 0) param.result = UNLOCK_RANGE
        }

                // ===== 方案 A：错误自动换链续播（修正：正确入口是 needChangePlayUrl） =====
        // 实测报错链路：内核 → $2.onVideoControlOriginError(errorId) →
        // needChangePlayUrl(errorId) 换链白名单判断 →
        //   true  → checkStartChangeContentLink 换链后直接 return（不报错）
        //   false → showPlayError 报错弹窗（错误码 10 不在白名单，现场走的这条）。
        // hook 恒返回 true：片尾数据边界错误自动转官方换链续数据，配合换链前
        // 重置 errorVideoRetryCount（见诊断6）实现循环续链。
        try {
            XposedHelpers.findAndHookMethod(
                "com.pikcloud.downloadlib.export.download.player.controller.XPanVodController",
                lpparam.classLoader, "needChangePlayUrl", Int::class.javaPrimitiveType,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val origin = param.result as? Boolean ?: return
                        if (!origin) {
                            param.result = true
                            log("DIAG needChange: errorId=${param.args[0]} false->true")
                        }
                    }
                })
                        log("needChangePlayUrl hooked")
        } catch (t: Throwable) {
            log("needChangePlayUrl 未命中 -> $t")
        }

        // ===== 卡住检测的控制器来源：getMediaPlayer 在正常播放中也会被频繁调用 =====
        // 只靠报错入口记控制器不够——三分之二处是“只 buffering、不报错”，
        // 报错入口根本不触发，watchdog 就永远拿不到控制器。所以在这里记。
        try {
            XposedHelpers.findAndHookMethod(
                "com.pikcloud.downloadlib.export.download.player.controller.XPanVodController",
                lpparam.classLoader, "getMediaPlayer",
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        lastXpan = param.thisObject
                        startWatchdog()
                    }
                })
            log("getMediaPlayer hooked")
        } catch (t: Throwable) {
            log("getMediaPlayer 未命中 -> $t")
        }

                // ===== 方案 C：片尾报错吞掉（播完的误报）+ 换链循环兜底 =====
        // 实测：报错时间≈视频时长——播到片尾内核报 errorId=10；换链重开仍从
        // 片尾继续 → 立即又错 → 死循环（卡加载零网速）。在错误处理入口拦截：
        // 片尾（pos≥95%duration）或累计换链≥3 次 → 吞掉并触发 onPlayerCompletion
        // （否则内核已停、UI 无任何状态通知 → 卡 loading）；非片尾 → 放行走换链。
        try {
            val cls = XposedHelpers.findClass(
                "com.pikcloud.downloadlib.export.download.player.controller.XPanVodController\$2",
                lpparam.classLoader)
            XposedBridge.hookAllMethods(cls, "onVideoControlOriginError", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val errorId = param.args[0] as? Int ?: return
                    // 卡住检测需要控制器引用：哪怕这次没换链，也要记下来启动 watchdog，
                    // 否则“只 buffering、不报错”的卡住永远没人管
                    try {
                        lastXpan = XposedHelpers.getObjectField(param.thisObject, "this$0")
                        startWatchdog()
                    } catch (t: Throwable) { /* 记不住就跳过，不影响原流程 */ }
                                        // 吞掉错误并触发正常完成流程（UI 收到 completion → 显示播放完成态）
                    fun swallow(reason: String) {
                        log("DIAG origin-error swallow: $reason")
                        param.result = null
                        try {
                            val xpan = XposedHelpers.getObjectField(param.thisObject, "this$0")
                            val player = XposedHelpers.callMethod(xpan, "getMediaPlayer")
                            if (player != null) {
                                // forceComplete(true)：setState(7) + 触发 onCompletion("0x1")
                                // → $19.onCompletion → onPlayerCompletion → UI 完成态
                                                                // （getVodPlayerController 依赖 Manager，错误时机返回 null，不用）
                                swallowCompletion = true  // 标记：本次完成由吞错触发，拦后续连播
                                XposedHelpers.callMethod(player, "forceComplete", true)
                                log("DIAG origin-error swallow: forceComplete triggered")
                            } else {
                                log("DIAG origin-error swallow: player null")
                            }
                        } catch (t: Throwable) {
                            log("DIAG origin-error swallow completion err: $t")
                        }
                    }
                    val count = changeLinkCount
                    if (count >= 3) {
                        swallow("count=$count>=3")
                        return
                    }
                    try {
                        val xpan = XposedHelpers.getObjectField(param.thisObject, "this$0")
                        val player = XposedHelpers.callMethod(xpan, "getMediaPlayer")
                        if (player != null) {
                                                        val pos = (XposedHelpers.callMethod(player, "getPosition") as? Int) ?: -1
                            val dur = (XposedHelpers.callMethod(player, "getDuration") as? Int) ?: -1
                            log("DIAG origin-error: id=$errorId pos=$pos dur=$dur")
                            if (dur > 0 && pos >= dur * 95 / 100) {
                                swallow("片尾 pos=$pos/dur=$dur")
                            }
                        }
                    } catch (t: Throwable) {
                        log("DIAG origin-error ctx err: $t")
                    }
                }
            })
                        log("onVideoControlOriginError hooked")
        } catch (t: Throwable) {
            log("onVideoControlOriginError 未命中 -> $t")
        }

        // ===== 拦自动连播：吞错完成不跳下一个视频 =====
        // 实测：拖到预览数据边界（两视频均≈66-68%）→ 吞错 → forceComplete →
        // onPlayerCompletion → list_loop 模式 → playNextOnComplete() → 跳下一个。
        // 吞错场景设 swallowCompletion 标志，此 hook 消费标志返回 null 阻止连播；
        // 正常播完标志为 false 不拦。调用处不使用返回值，返回 null 安全。
        try {
            XposedHelpers.findAndHookMethod(
                "com.pikcloud.downloadlib.export.download.player.controller.VodPlayerController",
                lpparam.classLoader, "playNextOnComplete",
                object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        if (swallowCompletion) {
                            swallowCompletion = false
                            param.result = null
                            log("DIAG block-next: 吞错完成拦截自动连播")
                        }
                    }
                })
            log("playNextOnComplete hooked")
        } catch (t: Throwable) {
            log("playNextOnComplete 未命中 -> $t")
        }

        // ===== 诊断日志（排查新链接"播放失败(10)"，纯观察不改行为，定位后可删） =====

        // 诊断1：请求入口——打印分支选择依据（globalFileToken / shareId / 兜底）
        try {
            val cls = XposedHelpers.findClass(
                "com.pikcloud.downloadlib.export.player.vod.selectvideo.SelectVideoAdapter",
                lpparam.classLoader)
            XposedBridge.hookAllMethods(cls, "getFileInfoForPlayer", object : XC_MethodHook() {
                                override fun beforeHookedMethod(param: MethodHookParam) {
                    swallowCompletion = false  // 新播放开始，复位吞错完成标志防残留误拦
                    // 修复：换链计数之前从不清零，播了几个视频后累计>=3，
                    // 后面的视频一报错就被直接吞掉/结束；新播放必须清零
                    changeLinkCount = 0
                    stallLinkCount = 0
                    lastPos = -1
                    lastPosTime = 0L
                    if (param.args.size == 6 && param.args[0] is String) {
                        val xFile = param.args[2]
                        val xShare = param.args[3]
                        val gft = xFile?.let {
                            try { XposedHelpers.callMethod(it, "getGlobalFileToken") as? String }
                            catch (t: Throwable) { "err" }
                        }
                        val shareId = xShare?.let {
                            try { XposedHelpers.callMethod(it, "getShareId") as? String }
                            catch (t: Throwable) { "err" }
                        }
                                                log("DIAG entry: usage=${param.args[0]} fid=${param.args[1]} " +
                            "xFile=${xFile != null} gft=$gft shareId=$shareId")
                        // 补打后两个参数（adTryToken/回调等请求侧关键信息）
                        log("DIAG entry-args: a4=${param.args[4]} (${param.args[4]?.javaClass?.simpleName}) " +
                            "a5=${param.args[5]?.javaClass?.simpleName}")
                    } else {
                        log("DIAG entry: overload args=${param.args.size} " +
                            "types=${param.args.joinToString { it?.javaClass?.simpleName ?: "null" }}")
                    }
                }
            })
            log("DIAG getFileInfoForPlayer hooked")
        } catch (t: Throwable) {
            log("DIAG getFileInfoForPlayer 未命中 -> $t")
        }

        // 诊断2：f0 分享接口原始响应（不触发即说明没走 f0 分支）
        try {
            val cls = XposedHelpers.findClass(
                "com.pikcloud.xpan.export.xpan.XPanNetwork\$53", lpparam.classLoader)
            XposedBridge.hookAllMethods(cls, "onCall", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (param.args.size >= 5) {
                        log("DIAG f0-resp: code=${param.args[0]} a=${param.args[1]} " +
                            "b=${param.args[2]} c=${param.args[3]} json=${param.args[4]}")
                    }
                }
            })
            log("DIAG XPanNetwork\$53 hooked")
        } catch (t: Throwable) {
            log("DIAG XPanNetwork\$53 未命中 -> $t")
        }

        // 诊断3：回调终点——最终 ret 与 msgContent（服务端错误原文）
        try {
            val cls = XposedHelpers.findClass(
                "com.pikcloud.vodplayer.vodmix.holder.VideoFragment\$25\$1", lpparam.classLoader)
            XposedBridge.hookAllMethods(cls, "onXPanOpDone", object : XC_MethodHook() {
                                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (param.args.size >= 5) {
                        log("DIAG done: op=${param.args[0]} ret=${param.args[2]} " +
                            "msg=${param.args[3]} key=${param.args[4]}")
                        // 补打服务端 XFile 限制字段——2/3 数据边界的控制信息
                        if (param.args.size >= 6) dumpXFileDiag("done-xfile", param.args[5])
                    }
                }
            })
            log("DIAG VideoFragment\$25\$1 hooked")
        } catch (t: Throwable) {
            log("DIAG VideoFragment\$25\$1 未命中 -> $t")
        }

        // 诊断4：失败探针——错误弹窗显示的最终环节，屏幕报错必触发，打印错误原文
        try {
            val cls = XposedHelpers.findClass(
                "com.pikcloud.downloadlib.export.download.player.views.VodPlayerView",
                lpparam.classLoader)
            XposedBridge.hookAllMethods(cls, "setErrorText", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    log("DIAG err-probe: title=${param.args[0]} msg=${param.args[1]} " +
                        "flag=${param.args[2]}")
                }
            })
            log("DIAG VodPlayerView.setErrorText hooked")
        } catch (t: Throwable) {
            log("DIAG setErrorText 未命中 -> $t")
        }

        // 诊断5：播放器错误现场——内核错误码、原始错误 ID、换链状态、实际拉流 URL
        try {
            val cls = XposedHelpers.findClass(
                "com.pikcloud.downloadlib.export.download.player.controller.VodPlayerController\$18",
                lpparam.classLoader)
            XposedBridge.hookAllMethods(cls, "onError", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    log("DIAG player-error: code=${param.args[1]} msg=${param.args[2]}")
                    try {
                        val ctrl = XposedHelpers.getObjectField(param.thisObject, "this$0")
                        val xpan = XposedHelpers.callMethod(ctrl, "getXPanVodController")
                        if (xpan != null) {
                            val eid = XposedHelpers.callMethod(xpan, "getOriginErrorId")
                            val retry = XposedHelpers.getObjectField(xpan, "errorVideoRetryCount")
                            val changed = XposedHelpers.getObjectField(xpan, "mHasChangeOrigin")
                            log("DIAG player-error ctx: originErrorId=$eid " +
                                "retry=$retry changed=$changed")
                        }
                        val ds = XposedHelpers.getObjectField(ctrl, "mDataSource")
                        if (ds != null) {
                            val url = XposedHelpers.callMethod(ds, "getPlayUrl")
                            log("DIAG player-error url: $url")
                        }
                    } catch (t: Throwable) {
                        log("DIAG player-error ctx err: $t")
                    }
                }
            })
            log("DIAG VodPlayerController\$18.onError hooked")
        } catch (t: Throwable) {
            log("DIAG onError 未命中 -> $t")
        }

        // 诊断6：换链触发——URL 失效重试的现场
        try {
            val cls = XposedHelpers.findClass(
                "com.pikcloud.downloadlib.export.download.player.controller.XPanVodController",
                lpparam.classLoader)
            XposedBridge.hookAllMethods(cls, "checkStartChangeContentLink", object : XC_MethodHook() {
                                                override fun beforeHookedMethod(param: MethodHookParam) {
                    val changed = XposedHelpers.getObjectField(param.thisObject, "mHasChangeOrigin")
                    val retry = XposedHelpers.getObjectField(param.thisObject, "errorVideoRetryCount")
                    // 方案 A：每次换链前重置计数——避免累计 10 次后走 startSpeedDetect 放弃换链
                    XposedHelpers.setIntField(param.thisObject, "errorVideoRetryCount", 0)
                    // 修复：mHasChangeOrigin 是一次性标志，不清零第二次换链会被拒，
                    // 这就是第一次换链后、再卡住就再也换不了链的原因之一
                    try { XposedHelpers.setBooleanField(param.thisObject, "mHasChangeOrigin", false) }
                    catch (t: Throwable) { log("DIAG change-link reset changed-flag err: $t") }
                    lastXpan = param.thisObject
                    startWatchdog()
                    changeLinkCount++
                    log("DIAG change-link: userOpen=${param.args[0]} " +
                        "changed=$changed retry=$retry count=$changeLinkCount")
                }
            })
                        log("DIAG checkStartChangeContentLink hooked")
        } catch (t: Throwable) {
            log("DIAG change-link 未命中 -> $t")
        }

        // 诊断7：换链回调——换链后的 XFile（contentLink 是否变化、限制字段是否变化）
        try {
            val cls = XposedHelpers.findClass(
                "com.pikcloud.downloadlib.export.download.player.controller.XPanVodController\$6",
                lpparam.classLoader)
            XposedBridge.hookAllMethods(cls, "onXPanOpDone", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (param.args.size >= 6) {
                        log("DIAG changelink-done: op=${param.args[0]} ret=${param.args[2]} " +
                            "msg=${param.args[3]}")
                        dumpXFileDiag("changelink-xfile", param.args[5])
                    } else {
                        log("DIAG changelink-done: args=${param.args.size}")
                    }
                }
            })
            log("DIAG XPanVodController\$6 hooked")
        } catch (t: Throwable) {
            log("DIAG XPanVodController\$6 未命中 -> $t")
        }
    }

    private fun hookMethod(
        lpparam: XC_LoadPackage.LoadPackageParam,
        className: String,
        methodName: String,
        after: (XC_MethodHook.MethodHookParam) -> Unit,
    ) {
        try {
            XposedHelpers.findAndHookMethod(
                className, lpparam.classLoader, methodName,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) = after(param)
                })
            log("$className.$methodName hooked")
        } catch (t: Throwable) {
            log("$className.$methodName 未命中 -> $t")
        }
    }

        private fun log(msg: String) = XposedBridge.log("[PikPakUnlock] $msg")

    /** 诊断：打印服务端 XFile 的限制/URL 关键字段（数据边界控制信息） */
    private fun dumpXFileDiag(tag: String, xFile: Any?) {
        if (xFile == null) { log("DIAG $tag: xFile=null"); return }
        try {
            val range = XposedHelpers.getObjectField(xFile, "anonymousPlayRange")
            val seconds = XposedHelpers.getObjectField(xFile, "anonymousPlaySeconds")
            val playSeconds = XposedHelpers.getObjectField(xFile, "playSeconds")
            val size = XposedHelpers.getObjectField(xFile, "size")
            log("DIAG $tag: range=$range seconds=$seconds playSeconds=$playSeconds size=$size")
                        val media = XposedHelpers.getObjectField(xFile, "defaultMedia")
            if (media != null) {
                val link = XposedHelpers.getObjectField(media, "contentLink") as? String
                // link 单独完整打印——URL 参数是试看标志的突破口，不能被 token 挤掉
                log("DIAG $tag-link: $link")
                val token = XposedHelpers.getObjectField(media, "contentLinkToken") as? String
                val expire = XposedHelpers.getObjectField(media, "expire")
                val vip = XposedHelpers.getObjectField(media, "vipLimit")
                log("DIAG $tag-media: vipLimit=$vip expire=$expire token=${token?.take(60)}...")
            }
        } catch (t: Throwable) {
            log("DIAG $tag err: $t")
        }
    }
}
