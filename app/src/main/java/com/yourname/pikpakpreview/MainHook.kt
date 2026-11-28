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
 * - 试看时长由 VideoFragment.E1()I 计算：
 *     E1 = min(XFile.getAnonymousPlaySeconds(),
 *              XFile.getAnonymousPlayRange() * 视频总时长)
 * - E1 的返回值（秒）在 VideoFragment 内被 10+ 处使用：
 *   1) ×1000 → D1() 格式化 → l1() 显示"试看剩余 xx，保存后播放完整视频"
 *   2) 进度条竖线（marker）位置
 *   3) 播放进度超限判断（U0 桥接方法供进度监听闭包调用）
 * - 因此 hook E1 返回超大值即可突破客户端全部限制。
 *
 * 风险提示：若服务端只下发前 300 秒的视频数据流，
 * hook 后进度条可拖过、提示消失，但播到该处仍会卡住——
 * 届时需抓包对比预览/完整播放 URL 差异再做第二阶段处理。
 */
class MainHook : IXposedHookLoadPackage {

    /** 试看时长兜底值：86400 秒（1 天），×1000 后仍远小于 Int.MAX_VALUE */
    private companion object {
        const val UNLOCK_SECONDS = 86400
    }

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        if (lpparam.packageName != "com.pikcloud.pikpak") return

        // 策略1：核心 —— 试看时长计算方法返回超大值
        // 覆盖倒计时、竖线、超时判断三条链路
        hookPreviewDurationCalc(lpparam)

        // 策略2：兜底 —— 试看秒数 getter 返回超大值
        // 覆盖 E1 之外直接读取该字段的位置（如压缩包预览分支）
        hookAnonPlaySeconds(lpparam)
    }

    /**
     * VideoFragment.E1()I → 86400
     * smali：.method public final E1()I（无参，返回 int）
     */
    private fun hookPreviewDurationCalc(lpparam: XC_LoadPackage.LoadPackageParam) {
        try {
            XposedHelpers.findAndHookMethod(
                "com.pikcloud.vodplayer.vodmix.holder.VideoFragment",
                lpparam.classLoader,
                "E1",
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        if (param.result is Int) param.result = UNLOCK_SECONDS
                    }
                })
            log("VideoFragment.E1 hooked")
        } catch (t: Throwable) {
            log("VideoFragment.E1 未命中 -> $t")
        }
    }

    /**
     * XFile.getAnonymousPlaySeconds()I → 86400
     * 服务端下发的匿名试看秒数（原值 300）
     */
    private fun hookAnonPlaySeconds(lpparam: XC_LoadPackage.LoadPackageParam) {
        try {
            XposedHelpers.findAndHookMethod(
                "com.pikcloud.xpan.export.xpan.bean.XFile",
                lpparam.classLoader,
                "getAnonymousPlaySeconds",
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        if (param.result is Int) param.result = UNLOCK_SECONDS
                    }
                })
            log("XFile.getAnonymousPlaySeconds hooked")
        } catch (t: Throwable) {
            log("XFile.getAnonymousPlaySeconds 未命中 -> $t")
        }
    }

    private fun log(msg: String) = XposedBridge.log("[PikPakUnlock] $msg")
}
