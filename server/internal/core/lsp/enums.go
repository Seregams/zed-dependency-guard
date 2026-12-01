package lsp

type lifecycle string

const (
	lifecycleUninitialized lifecycle = "uninitialized"
	lifecycleRunning       lifecycle = "running"
	lifecycleShutDown      lifecycle = "shut_down"
)
