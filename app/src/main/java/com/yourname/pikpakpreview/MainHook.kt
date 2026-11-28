package com.yourname.pikpakpreview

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
  * 第二阶段（换链续播）：实测服务端预览数据流约 120 秒耗尽后内核报错码 10。
 * onError 读 PlayerConfig.u()（唯一调用方）判断错误码是否可换链——
 * hook 把 "10" 塞进列表 → 报错自动转官方换链（重新请求播放信息续一段数据），
 * 并重置 errorVideoRetryCount 避免累计 10 次后放弃换链，实现循环续播。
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

        // ===== 诊断日志（排查新链接"播放失败(10)"，纯观察不改行为，定位后可删） =====

        // 诊断1：请求入口——打印分支选择依据（globalFileToken / shareId / 兜底）
        try {
            val cls = XposedHelpers.findClass(
                "com.pikcloud.downloadlib.export.player.vod.selectvideo.SelectVideoAdapter",
                lpparam.classLoader)
            XposedBridge.hookAllMethods(cls, "getFileInfoForPlayer", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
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
                    } else {
                        log("DIAG entry: overload args=${param.args.size}")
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
                    log("DIAG change-link: userOpen=${param.args[0]} " +
                        "changed=$changed retry=$retry -> reset0")
                }
            })
            log("DIAG checkStartChangeContentLink hooked")
        } catch (t: Throwable) {
            log("DIAG change-link 未命中 -> $t")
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
}
