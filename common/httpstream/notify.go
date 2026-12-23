// Package httpstream — извещение о конце HTTP-потока, несущего соединение.
package httpstream

import (
	"context"
	"io"
)

// Notifier встраивается в соединение поверх HTTP-запроса и реализует
// N.CloseNotifier: relay, дочитав ответ, ждёт конца потока вместо того, чтобы
// сразу закрыть соединение вместе с недоотправленной загрузкой.
type Notifier struct {
	ctx context.Context
}

func NewNotifier(ctx context.Context) Notifier {
	return Notifier{ctx}
}

func (n Notifier) NotifyClose(callback func()) {
	context.AfterFunc(n.ctx, callback)
}

// RequestBody — тело запроса поверх io.Pipe. Транспорт закрывает его, когда
// поток завершён или сервер перестал принимать загрузку, — тогда зовётся Done.
type RequestBody struct {
	*io.PipeReader
	Done context.CancelFunc
}

func (b *RequestBody) Close() error {
	b.Done()
	return b.PipeReader.Close()
}
