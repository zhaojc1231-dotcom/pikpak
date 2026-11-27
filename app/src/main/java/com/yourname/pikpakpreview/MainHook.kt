package com.yourname.pikpakpreview

import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage

class MainHook : IXposedHookLoadPackage {

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
                // 包名已从 XAPK manifest 确认
        if (lpparam.packageName != "com.pikcloud.pikpak") return

                        // 已知现象：预览 5 分钟，进度条上有竖线（marker），
        // 播放超过竖线后弹"保存到网盘继续观看"提示。
        // APK：PikPak 2.5.1（com.pikcloud.pikpak），来源 APKPure xapk。
        // 三层限制对应三个策略，按 jadx 定位结果逐个启用：

        // ===== 策略1：hook 预览时长 getter（300 秒），返回超大值 =====
        // 效果：竖线被推到极后面 / 判断永远不超时
        hookPreviewDuration(lpparam)

        // ===== 策略2：hook 进度监听里的超线判断，永远返回 false =====
        // 定位：jadx 搜 "保存到网盘" / "继续观看" 文案 → 找到调用处 →
        //       往上找它的触发条件（通常是 position >= previewDuration）
        hookTrialExpiredCheck(lpparam)

        // ===== 策略3：兜底 —— hook 弹窗展示方法，不让它弹 =====
        hookTrialDialog(lpparam)

        // ===== 策略4：hook 竖线位置计算，把 marker 画到末尾 =====
        // 定位：SeekBar/PlayerSeekBar 的 setMarkerPosition / 预览进度计算
        hookSeekBarMarker(lpparam)
    }

        /**
     * 策略1：把返回预览时长的方法改成返回 100 小时。
     * 已知预览为 5 分钟（300_000ms），jadx 搜 300_000 / 300000 / 300
     * 或搜 "previewDuration" / "trialSeconds" 定位。
     */
    private fun hookPreviewDuration(lpparam: XC_LoadPackage.LoadPackageParam) {
        val targetClass = "com.pikpak.xxx.PreviewConfig" // ← jadx 确认
        val targetMethod = "getPreviewDuration"          // ← jadx 确认
        try {
            XposedHelpers.findAndHookMethod(
                targetClass, lpparam.classLoader, targetMethod,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        when (param.result) {
                            is Int -> param.result = 360_000_000
                            is Long -> param.result = 360_000_000L
                        }
                    }
                })
            log("preview duration hooked")
        } catch (t: Throwable) {
            log("preview duration 未命中: $targetClass#$targetMethod -> $t")
        }
    }

        /**
     * 策略2：超线/超时判断方法直接返回 false（未超时）。
     * 定位：jadx 搜字符串 "保存到网盘" 或 "继续观看"（在 strings.xml 或
     * 代码常量里），找到弹窗调用处，再找调用它的 if 条件对应的方法。
     */
    private fun hookTrialExpiredCheck(lpparam: XC_LoadPackage.LoadPackageParam) {
        val targetClass = "com.pikpak.xxx.PreviewManager" // ← jadx 确认
        val targetMethod = "isPreviewExpired"             // ← jadx 确认
        try {
            XposedHelpers.findAndHookMethod(
                targetClass, lpparam.classLoader, targetMethod,
                object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.result = false
                    }
                })
            log("expired check hooked")
        } catch (t: Throwable) {
            log("expired check 未命中 -> $t")
        }
    }

        /**
     * 策略3："保存到网盘继续观看"弹窗直接拦截，不展示。
     * 定位：jadx 搜 "保存到网盘" → 弹窗类 → hook 它的 show()/showNow()
     * 或展示它的 Fragment 方法。
     */
    private fun hookTrialDialog(lpparam: XC_LoadPackage.LoadPackageParam) {
        val candidates = listOf(
            // "com.pikpak.xxx.SaveToNetdiskDialog" to "show",
        )
        for ((cls, m) in candidates) {
            try {
                XposedHelpers.findAndHookMethod(
                    cls, lpparam.classLoader, m,
                    object : XC_MethodHook() {
                        override fun beforeHookedMethod(param: MethodHookParam) {
                            param.result = null // 静默吞掉
                            log("blocked dialog: $cls#$m")
                        }
                    })
            } catch (t: Throwable) {
                log("dialog 未命中: $cls#$m")
            }
        }
    }

        /**
     * 策略4：进度条竖线（marker）位置计算改成不设限。
     * 定位：jadx 搜 "setMarker" / "markerPosition" / "previewLine"，
     * 或从播放器进度条控件类往回调用链找。
     */
    private fun hookSeekBarMarker(lpparam: XC_LoadPackage.LoadPackageParam) {
        val targetClass = "com.pikpak.xxx.PlayerSeekBar" // ← jadx 确认
        val targetMethod = "setPreviewMarker"            // ← jadx 确认
        try {
            XposedHelpers.findAndHookMethod(
                targetClass, lpparam.classLoader, targetMethod,
                Int::class.javaPrimitiveType,
                object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        // 把竖线推到很后面，等于不显示限制
                        param.args[0] = Int.MAX_VALUE
                    }
                })
            log("seekbar marker hooked")
        } catch (t: Throwable) {
            log("seekbar marker 未命中: $targetClass#$targetMethod -> $t")
        }
    }

    private fun log(msg: String) = XposedBridge.log("[PikPakUnlock] $msg")
}
