# Renders docs/demo.gif with charmbracelet/vhs. Run from the repository root:   vhs scripts/demo.tape
# Shows the core idea in about 30 seconds: one question, then the same app gets different advice
# as a banking app and as a news app. `uvx masaudit` runs this checkout's source, not a cached build,
# so the GIF matches the version being released.

Output docs/demo.gif
Set Shell "bash"
Set FontFamily "Menlo"
Set FontSize 19
Set LineHeight 1.25
Set Width 1200
Set Height 1010
Set Padding 28
Set Margin 28
Set MarginFill "#2B3A67"
Set BorderRadius 14
Set WindowBar Colorful
Set WindowBarSize 44
Set CursorBlink false
Set Framerate 25
Set TypingSpeed 60ms
Set Theme { "name": "masaudit", "background": "#0F1524", "foreground": "#E6EAF2", "cursor": "#7DD3FC", "selection": "#2B3A67", "black": "#1B2438", "red": "#FF7A85", "green": "#6EE7A8", "yellow": "#FFCB6B", "blue": "#82AAFF", "magenta": "#C792EA", "cyan": "#7DD3FC", "white": "#E6EAF2", "brightBlack": "#7C88A3", "brightRed": "#FF7A85", "brightGreen": "#6EE7A8", "brightYellow": "#FFCB6B", "brightBlue": "#82AAFF", "brightMagenta": "#C792EA", "brightCyan": "#7DD3FC", "brightWhite": "#FFFFFF" }

Hide
Type `export REPO="$PWD" && rm -rf /tmp/acme-wallet && cp -R examples/acme-wallet /tmp/acme-wallet && cd /tmp/acme-wallet`
Enter
Type `uvx() { shift; PYTHONPATH="$REPO/src" python3 -m masaudit "$@"; } && export PS1='\[\e[32m\]> \[\e[0m\]' && clear`
Enter
Sleep 1s
# Start on the menu: the first frame is also what a still preview shows.
Type "uvx masaudit ."
Enter
Wait+Screen@30s /Number or name/
Show

Sleep 5s
Type@110ms "banking"
Sleep 600ms
Enter
# Fixed pauses from here: vhs can't match text once the window has scrolled.
Sleep 1500ms
Enter
Sleep 7s

Hide
Type "clear"
Enter
Sleep 300ms
Show
Type "# The same code, as a news app:"
Enter
Type "uvx masaudit . --app-type news"
Sleep 400ms
Enter
Wait+Screen@30s /Next: open/
Sleep 7s

Hide
Type `cd / && rm -rf /tmp/acme-wallet`
Enter
Sleep 300ms
