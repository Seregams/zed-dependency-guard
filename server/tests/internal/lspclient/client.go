package lspclient

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

func New(r io.Reader, w io.Writer) *Client {
	return &Client{w: w, r: bufio.NewReader(r)}
}

func InitializeParams() map[string]any {
	return map[string]any{
		"processId":    nil,
		"rootUri":      nil,
		"capabilities": map[string]any{},
		"clientInfo":   map[string]any{"name": "test-client", "version": "1.0"},
	}
}

func (c *Client) Call(method string, params any) (Message, error) {
	id, err := c.Send(method, params)
	if err != nil {
		return Message{}, err
	}
	return c.WaitResponse(id)
}

func (c *Client) Send(method string, params any) (int, error) {
	c.nextID++
	id := c.nextID
	if err := c.write(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
		return 0, err
	}
	return id, nil
}

// WaitResponse reads messages until the response to request id arrives. Messages from the server that
// arrive meanwhile are kept for WaitRequest and TakeNotifications.
func (c *Client) WaitResponse(id int) (Message, error) {
	for {
		msg, err := c.read()
		if err != nil {
			return Message{}, fmt.Errorf("wait for response %d: %w", id, err)
		}
		if msg.Method == "" && msg.ID != nil && *msg.ID == id {
			return msg, nil
		}
		c.received = append(c.received, msg)
	}
}

func (c *Client) TakeNotifications(method string) []Message {
	matches := isNotification(method)
	taken := []Message{}
	c.received = slices.DeleteFunc(c.received, func(msg Message) bool {
		if matches(msg) {
			taken = append(taken, msg)
			return true
		}
		return false
	})
	return taken
}

// WaitRequest reads messages until the server sends a request with this method. Messages that arrive
// meanwhile are kept, and a matching request that arrived earlier is returned at once.
func (c *Client) WaitRequest(method string) (Message, error) {
	if i := slices.IndexFunc(c.received, isRequest(method)); i >= 0 {
		msg := c.received[i]
		c.received = slices.Delete(c.received, i, i+1)
		return msg, nil
	}
	for {
		msg, err := c.read()
		if err != nil {
			return Message{}, fmt.Errorf("wait for %s request: %w", method, err)
		}
		if isRequest(method)(msg) {
			return msg, nil
		}
		c.received = append(c.received, msg)
	}
}

func (c *Client) Respond(id int, result any) error {
	return c.write(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (c *Client) ReceivedRequests(method string) int {
	return len(slices.DeleteFunc(slices.Clone(c.received), func(msg Message) bool { return !isRequest(method)(msg) }))
}

func isNotification(method string) func(Message) bool {
	return func(msg Message) bool { return msg.ID == nil && msg.Method == method }
}

func isRequest(method string) func(Message) bool {
	return func(msg Message) bool { return msg.ID != nil && msg.Method == method }
}

func (c *Client) Notify(method string, params any) error {
	return c.write(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

func (c *Client) write(msg map[string]any) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("encode %v: %w", msg["method"], err)
	}
	if _, err := fmt.Fprintf(c.w, "Content-Length: %d\r\n\r\n%s", len(body), body); err != nil {
		return fmt.Errorf("send %v: %w", msg["method"], err)
	}
	return nil
}

func (c *Client) read() (Message, error) {
	length, err := c.readContentLength()
	if err != nil {
		return Message{}, err
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(c.r, body); err != nil {
		return Message{}, fmt.Errorf("read message body: %w", err)
	}
	var msg Message
	if err := json.Unmarshal(body, &msg); err != nil {
		return Message{}, fmt.Errorf("decode message %s: %w", body, err)
	}
	return msg, nil
}

func (c *Client) readContentLength() (int, error) {
	length := -1
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return 0, fmt.Errorf("read message header: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if value, ok := strings.CutPrefix(line, "Content-Length: "); ok {
			if length, err = strconv.Atoi(value); err != nil {
				return 0, fmt.Errorf("parse Content-Length %q: %w", value, err)
			}
		}
	}
	if length < 0 {
		return 0, errors.New("message without Content-Length header")
	}
	return length, nil
}
