//go:embed kernel.bin
var kernelImage []byte
//go:embed rootfs.tar.gz
var rootfs []byte
//go:embed assets/*
var assets embed.FS
//go:embed templates/index.html
var indexHTML []byte
//go:embed config.yaml
var configBytes []byte