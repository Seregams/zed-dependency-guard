package lspclient

import (
	"bufio"
	"encoding/json"
	"io"
)

type Client struct {
	w        io.Writer
	r        *bufio.Reader
	nextID   int
	received []Message
}

type Message struct {
	ID     *int            `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *Error          `json:"error"`
}

type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
