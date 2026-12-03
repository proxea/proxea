# Scene: credential stuffing against /login.
# Real command, real demo stack. The clip stops once the first slow tarpit
# response is visible — the attack is cut short so the clip stays compact.

Output "demo/media/out/credstuff.mp4"

Require docker
Require curl

Set Shell "bash"
# This scene's explanatory tarpit row is the longest line in the set. A
# slightly smaller font and tighter padding keep it on one terminal row.
Set FontSize 16
Set Width 1280
Set Height 720
Set Padding 24
Set Framerate 30
Set TypingSpeed 24ms
Set Theme "GitHub Dark"
Set CursorBlink false

Hide
Type "cd demo"
Enter
Type "export ATTACK_TIMEOUT=5"
Enter
Type "clear"
Enter
Show

Type "docker compose --profile attacks run --rm attacks credstuff"
Enter

# Four-digit milliseconds = the tarpit is holding the credential-stuffing
# client instead of answering at normal speed.
Wait+Screen@30s /[4-9][0-9][0-9][0-9]ms/
Sleep 2500ms

Hide
Ctrl+C
Sleep 500ms
