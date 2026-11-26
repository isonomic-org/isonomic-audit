cmd := exec.Command("sh", "-c", userInput)
out, err := exec.Command("ls", dir).Output()
cmd := exec.CommandContext(ctx, "git", "clone", repoURL)
err := syscall.Exec("/bin/sh", args, env)