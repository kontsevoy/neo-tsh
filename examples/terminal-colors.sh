#!/usr/bin/env bash
# Print the two selected palettes in a terminal with 24-bit (truecolor) support.
# Run with ./terminal-colors.sh. No external commands or theme changes needed.

set -eu

# These are the exact colors from terminal-palettes.png, including the contrast
# adjustments made for the preview. Each value is #RRGGBB: two hexadecimal
# digits each for red, green and blue, ranging from 00 (none) to FF (full).
# The background is separate from the four text colors in each palette.

# Catppuccin — light (row 01, left)
readonly LIGHT_BG='#EFF1F5'       # Cool off-white, the Latte base behind the text.
readonly LIGHT_ERROR='#BC3158'    # Raspberry red for failures that need attention.
readonly LIGHT_WARNING='#AB500F'  # Deep burnt orange so warnings stand out on white.
readonly LIGHT_TIP='#793ABF'      # Violet for both suggestions and command names.
readonly LIGHT_COMMENT='#75798E'  # Muted blue-gray for lower-contrast comments.

# Tokyo Night — dark (row 04, right)
readonly DARK_BG='#1A1B26'        # Midnight blue, the Tokyo Night background.
readonly DARK_ERROR='#F7768E'     # Coral pink for errors against the dark base.
readonly DARK_WARNING='#FF9E64'   # Soft orange for warnings, distinct from the pink.
readonly DARK_TIP='#7AA2F7'       # Periwinkle blue for tips and command names.
readonly DARK_COMMENT='#7D87AB'   # Dusty blue-gray to keep comments quieter.

# ANSI truecolor sequences take decimal channels separated by semicolons.
# Skip the leading '#' and use Bash's 16# prefix to read each pair as hex.
# For example, #FF9E64 becomes 255;158;100. Keep the hex values above as the
# single source for both the displayed labels and the actual terminal colors.
rgb() {
    local hex=$1
    printf '%d;%d;%d' "$((16#${hex:1:2}))" "$((16#${hex:3:2}))" "$((16#${hex:5:2}))"
}

# Paint one fixed-width line, including the padding. ANSI 48;2 sets the
# background and 38;2 sets the foreground. Reset before every newline so the
# colors stay inside the sample and never carry over to the next shell prompt.
line() {
    local bg=$1 fg=$2 label=$3 sample=$4
    printf '\033[48;2;%sm\033[38;2;%sm  %-7s  %-36s  \033[0m\n' \
        "$bg" "$(rgb "$fg")" "$label" "$sample"
}

# Use the same test pattern for both palettes. The first hex code identifies
# the background; the four below it identify the foreground colors in use.
palette() {
    local name=$1 background=$2 error=$3 warning=$4 tip=$5 comment=$6
    local bg
    bg=$(rgb "$background")

    line "$bg" "$tip"     "$background" "$name"
    line "$bg" "$error"   "$error"      'error    Port 3000 is busy'
    line "$bg" "$warning" "$warning"    'warn     Retry disabled'
    line "$bg" "$tip"     "$tip"        'tip      Try serve ./public -p 3001'
    line "$bg" "$comment" "$comment"    '# Starting local server'
}

palette 'Catppuccin / light' "$LIGHT_BG" "$LIGHT_ERROR" "$LIGHT_WARNING" "$LIGHT_TIP" "$LIGHT_COMMENT"
printf '\n'
palette 'Tokyo Night / dark' "$DARK_BG" "$DARK_ERROR" "$DARK_WARNING" "$DARK_TIP" "$DARK_COMMENT"
