#!/bin/bash
# ==============================================================================
#  macOS 重签名工具 (WorkBuddy Prompt Patcher v4.0 专用)
# ==============================================================================
#  为什么需要它：
#    /Applications/WorkBuddy.app 是 Apple 公证过的 Developer ID 签名包。
#    一旦在 app.asar.unpacked 里改写 .tpl 模板，CodeResources 的资源哈希
#    就不再匹配 → codesign --verify 报 "a sealed resource is missing or invalid"，
#    spctl --assess 直接判定不可信，后续 macOS 版本可能拒绝启动。
#
#  本脚本把整个 bundle 按「由内到外」顺序 ad-hoc 重签一遍：
#    1) 先清理残留隔离属性 (xattr -cr)，避免阻断签名
#    2) 先签所有「叶子」Mach-O 原生组件（不注入进程 entitlements，排除纯文本脚本）：
#       - Contents/Frameworks 下的动态库与辅助二进制（如 Electron Framework 的
#         Libraries/libffmpeg.dylib、libEGL.dylib、libGLESv2.dylib、libvk_swiftshader.dylib，
#         Helpers/chrome_crashpad_handler，Squirrel 的 Resources/ShipIt 等）
#       - Contents/Resources 与 app.asar.unpacked 下的 .dylib / .node / 原生 Mach-O CLI
#         (如 betterleaks / sandbox-cli / codebuddy)，避免 Team ID 不一致被 dyld 拒载
#    3) 按路径深度倒序签所有嵌套 bundle：
#       - .framework 仅做标准 ad-hoc 签名（不附加进程级 entitlements）
#       - .app / .appex / .xpc 仅保留 Electron V8 JIT 必需的非受限 entitlements
#    4) 最后签外层主 .app bundle（附非受限 JIT entitlements，不原样照搬腾讯 Developer ID
#       受限 entitlements 与 flags=runtime，防止 Apple Silicon / macOS Sonoma+ 被 AMFI SIGKILL）
#
#  用法: ./macos_resign.sh ["/Applications/WorkBuddy.app"] [--verbose]
# ==============================================================================
#  --- 修复记录 ----------------------------------------------------------------
#  [FIX-1] bash 3.2 解析缺陷（致命）
#          原版把 `case ... )` 写在 $( ) 命令替换内。macOS 自带的 bash 3.2.57
#          会把 case 模式末尾的 `)` 误判为命令替换的结束符：
#              $ /bin/bash -c 'X="$(case a in a) echo y;; esac)"; echo "[$X]"'
#              command substitution: line 1: syntax error near unexpected token `newline'
#          后果：LEAVES 变量被清空 → 0 个 Mach-O 被签名 → 重签必然失败。
#          注意 `bash -n` 静态检查是通过的，该缺陷只在运行时暴露。
#          修法：把 case 移出 $( )，改用 awk 过滤 + 外层 while 循环。
#
#  [FIX-2] TCC「App 管理」预检
#          macOS 13+ 起，非授权进程修改**其他 .app 包内**文件一律返回 EPERM(1)
#          (kTCCServiceSystemPolicyAppBundles)。该错误与普通文件权限无关：
#          属主是自己、mode 644、无 uchg、test -w 返回 YES，写入照样失败。
#          原版把它静默吞掉，最终只留一句「外层 bundle 重签失败」，误导排查方向。
#          修法：动手前先探测可写性，失败时直接给出可执行的修复指引。
#
#  [FIX-3] codesign 失败不再静默
#          原版所有 codesign 调用都带 >/dev/null 2>&1，真实报错全被吞掉。
# ==============================================================================

APP="${1:-/Applications/WorkBuddy.app}"
APP="${APP%/}"
VERBOSE=0
[ "${2:-}" = "--verbose" ] && VERBOSE=1

log() { [ "$VERBOSE" -eq 1 ] && echo "    $*"; return 0; }

if [ ! -d "$APP" ]; then
  echo "[!] 找不到应用包: $APP"
  exit 1
fi

if ! command -v codesign >/dev/null 2>&1; then
  echo "[!] 系统未提供 codesign，无法重签。"
  exit 1
fi

echo "==> 目标: $APP"

# ------------------------------------------------------- [FIX-2] TCC 预检
# 在 bundle 内建一个探针文件；EPERM 即代表调用方缺少「App 管理」授权。
PROBE="$APP/Contents/.__wb_tcc_probe"
if ! ( : > "$PROBE" ) 2>/dev/null; then
  echo ""
  echo "[✗] TCC 预检失败：当前进程无权写入该 .app 包。"
  echo "    这是 macOS 13+ 的「App 管理」(kTCCServiceSystemPolicyAppBundles) 保护，"
  echo "    不是普通文件权限问题（chmod / sudo 都解决不了）。"
  echo ""
  echo "    修复方式（二选一）："
  echo "      A) 系统设置 → 隐私与安全性 → App 管理 → 打开你所用的终端(App) 开关，"
  echo "         然后 ⌘Q 完全退出并重开该终端，再运行本脚本。"
  echo "      B) 终端执行："
  echo "         tccutil reset SystemPolicyAppBundles com.apple.Terminal"
  echo "         （若用 iTerm2 则改成 com.googlecode.iterm2），"
  echo "         重跑脚本，弹窗时点「允许」。"
  echo ""
  echo "    自查当前授权状态："
  echo "      sqlite3 \"\$HOME/Library/Application Support/com.apple.TCC/TCC.db\" \\"
  echo "        \"select client,auth_value from access where service='kTCCServiceSystemPolicyAppBundles';\""
  echo "      （auth_value: 0=拒绝 2=允许）"
  echo ""
  exit 2
fi
rm -f "$PROBE"

xattr -cr "$APP" 2>/dev/null || true

TMP_ENT="$(mktemp -t wb_entitlements.XXXXXX.plist)"
trap 'rm -f "$TMP_ENT"' EXIT
cat > "$TMP_ENT" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <true/>
  <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
  <true/>
  <key>com.apple.security.cs.disable-library-validation</key>
  <true/>
  <key>com.apple.security.cs.allow-dyld-environment-variables</key>
  <true/>
</dict>
</plist>
PLIST

sign_leaf() {
  codesign --force --sign - --timestamp=none "$1"
}

sign_framework_bundle() {
  codesign --force --sign - --timestamp=none "$1"
}

sign_app_bundle() {
  codesign --force --sign - --entitlements "$TMP_ENT" --timestamp=none "$1"
}

is_macho() {
  /usr/bin/file -b "$1" 2>/dev/null | grep -q 'Mach-O'
}

# --- 1. 收集全包叶子 Mach-O：Frameworks/Libraries/*.dylib + Helpers + ShipIt + Resources/*.dylib/*.node/CLI ---
# [FIX-1] 原版在 $( ) 内使用 case，被 bash 3.2 解析器打断。这里把过滤逻辑
#         交给 awk，case 判断移到命令替换之外。
RAW_CAND=""
if [ -d "$APP/Contents" ]; then
  RAW_CAND="$(find "$APP/Contents" -type f \
      \( -name '*.dylib' -o -name '*.node' -o -name '*.so' -o -perm -u+x \) 2>/dev/null \
    | awk '
        function base(s,  n,a){ n=split(s,a,"/"); return a[n] }
        {
          # 跳过由外层 .app / .appex / .xpc 统一签名的主二进制
          if ($0 ~ /\/Contents\/MacOS\//) next
          # 跳过 .framework 的主二进制 (Versions/<ver>/<FrameworkName>)，交由步骤 4 签框架本身
          n=split($0, p, "/"); fwidx=0
          for (i=1;i<=n;i++) if (p[i] ~ /\.framework$/) fwidx=i
          if (fwidx>0) {
            fwname=p[fwidx]; sub(/\.framework$/, "", fwname)
            if (base($0)==fwname) next
          }
          print
        }' \
    | sort -u)"
fi

# 严格过滤 Mach-O，绝不误签 .sh / .js / .py 等纯文本可执行脚本
LEAVES=""
while IFS= read -r cand; do
  [ -z "$cand" ] && continue
  if is_macho "$cand"; then
    LEAVES="${LEAVES}${cand}"$'\n'
  else
    log "跳过非 Mach-O: $cand"
  fi
done <<< "$RAW_CAND"

# --- 2. 收集嵌套 bundle ---
BUNDLES="$(find "$APP" \
  \( -name '*.app' -o -name '*.framework' -o -name '*.appex' -o -name '*.xpc' \) \
  -type d 2>/dev/null | grep -Fxv "$APP" | sort)"

# --- 3. 先签叶子 Mach-O（最内层） ---
LC=0; LF=0
while IFS= read -r bin; do
  [ -z "$bin" ] && continue
  if sign_leaf "$bin" >/dev/null 2>&1; then
    LC=$((LC + 1)); log "signed: $bin"
  else
    LF=$((LF + 1)); echo "    [x] 签名失败: $bin"
    [ "$VERBOSE" -eq 1 ] && sign_leaf "$bin" 2>&1 | head -3
  fi
done <<< "$LEAVES"

# --- 4. 再签嵌套 bundle，深度倒序（内层先、外层后） ---
SORTED="$(printf '%s\n' "$BUNDLES" | awk '{print length($0)"\t"$0}' | sort -rn | cut -f2-)"
BC=0; BF=0
while IFS= read -r item; do
  [ -z "$item" ] && continue
  # [FIX-1] 原版此处用 case，改为 if —— 同样是为了避开 bash 3.2 的解析坑
  if [[ "$item" == *.framework ]]; then
    if sign_framework_bundle "$item" >/dev/null 2>&1; then
      BC=$((BC + 1)); log "signed framework: $item"
    else
      BF=$((BF + 1)); echo "    [x] 框架签名失败: $item"
      [ "$VERBOSE" -eq 1 ] && sign_framework_bundle "$item" 2>&1 | head -3
    fi
  else
    if sign_app_bundle "$item" >/dev/null 2>&1; then
      BC=$((BC + 1)); log "signed bundle: $item"
    else
      BF=$((BF + 1)); echo "    [x] 嵌套包签名失败: $item"
      [ "$VERBOSE" -eq 1 ] && sign_app_bundle "$item" 2>&1 | head -3
    fi
  fi
done <<< "$SORTED"

echo "==> 已重签: $BC 个嵌套 bundle + $LC 个 Mach-O 二进制/动态库 (失败: $BF + $LF)"

# --- 5. 最后签外层主 bundle ---
# [FIX-3] 失败时打印真实报错，不再静默
if sign_app_bundle "$APP" >/dev/null 2>&1; then
  echo "==> 已重签外层 bundle"
else
  echo "[!] 外层 bundle 重签失败，真实报错如下："
  sign_app_bundle "$APP" 2>&1 | head -10
  exit 1
fi

# --- 6. 校验 ---
echo "==> 校验签名完整性..."
VERIFY_OUT="$(codesign --verify --deep --strict "$APP" 2>&1)"
VERIFY_RC=$?
if [ "$VERIFY_RC" -eq 0 ] && [ -z "$VERIFY_OUT" ]; then
  echo "    [OK] codesign --verify --deep --strict 通过"
  echo "    [提示] ad-hoc 签名已生效；spctl 会拒绝是预期行为（无公证），不影响启动。"
  exit 0
else
  echo "    [!!] codesign 校验未通过 (exit=$VERIFY_RC):"
  echo "$VERIFY_OUT" | head -8
  exit 1
fi
