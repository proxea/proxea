# Scene: enumeration against the edge.
# Real command, real demo stack. The clip stops after the first multi-second
# tarpit response row is visible; Hide only covers shell setup and teardown.

Output "demo/media/out/enumerate.mp4"

Require docker
Require curl

Set Shell "bash"
Set FontSize 18
Set Width 1280
Set Height 720
Set Padding 36
Set Framerate 30
Set TypingSpeed 24ms
Set Theme "GitHub Dark"
Set CursorBlink false

Hide
Type "cd demo"
Enter
Type "export PS1='$ '"
Enter
Type "export ATTACK_TIMEOUT=5"
Enter
Type "clear"
Enter
Show

Type "docker compose --profile attacks run --rm attacks enumerate"
Enter

# Attack rows print elapsed milliseconds as integer + "ms". A four-digit
# value means the scoring engine has put the attacker in the 8s tarpit.
Wait+Screen@30s /[4-9][0-9][0-9][0-9]ms/
Sleep 1500ms

Hide
Ctrl+C
Sleep 500ms
