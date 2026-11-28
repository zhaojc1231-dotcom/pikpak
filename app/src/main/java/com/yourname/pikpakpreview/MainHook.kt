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
 *     setAllowPlaySecond(getAnonymousPlaySeconds())   // 300 秒
 *     setAllowPlayRange(getAnonymousPlayRange())      // 0.083 比例
 *   VodPlayerController 读 getAllowPlaySecond()/getAllowPlayRange()
 *   做进度条竖线定位与超限暂停判断（VodPlayerController.smali 1562-1634/8651 行）。
 *
 * 首版只 hook 了链路 A（E1 + getAnonymousPlaySeconds），实测不生效——
 * 因为竖线/暂停走链路 B，且 allowPlayRange 未被覆盖。
 * 本版在读取端（XLPlayerDataSource getter）直接返回无限制值，两链路同时失效。
 *
 * 风险提示：若服务端只下发前 300 秒的视频数据流，
 * hook 后进度条可拖过、提示消失，但播到该处仍会卡住——
 * 届时需抓包对比预览/完整播放 URL 差异再做第二阶段处理。
 */
class MainHook : IXposedHookLoadPackage {

    private companion object {
        /** 试看秒数兜底值：86400 秒（1 天） */
        const val UNLOCK_SECONDS = 86400L
        /** 试看比例兜底值：1.0 = 100% 可播 */
        const val UNLOCK_RANGE = 1.0
    }

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        if (lpparam.packageName != "com.pikcloud.pikpak") return

        // ===== 链路 A：UI 层（倒计时文案） =====
        hookMethod(lpparam,
            "com.pikcloud.vodplayer.vodmix.holder.VideoFragment", "E1",
            after = { param -> if (param.result is Int) param.result = UNLOCK_SECONDS.toInt() })

        hookMethod(lpparam,
            "com.pikcloud.xpan.export.xpan.bean.XFile", "getAnonymousPlaySeconds",
            after = { param -> if (param.result is Int) param.result = UNLOCK_SECONDS.toInt() })

        // ===== 链路 B 源头：x2 写入数据源前的比例值 =====
        hookMethod(lpparam,
            "com.pikcloud.xpan.export.xpan.bean.XFile", "getAnonymousPlayRange",
            after = { param -> if (param.result is Double) param.result = UNLOCK_RANGE })

        // ===== 链路 B 读取端：controller 取值处直接返回无限制值 =====
        hookMethod(lpparam,
            "com.pikcloud.downloadlib.export.player.vodnew.player.datasource.XLPlayerDataSource",
            "getAllowPlaySecond",
            after = { param -> if (param.result is Long) param.result = UNLOCK_SECONDS })

        hookMethod(lpparam,
            "com.pikcloud.downloadlib.export.player.vodnew.player.datasource.XLPlayerDataSource",
            "getAllowPlayRange",
            after = { param -> if (param.result is Double) param.result = UNLOCK_RANGE })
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
