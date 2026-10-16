// Package queue es una cola mínima de ids de escaneo sobre Redis.
package queue

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

const key = "vigia:jobs"

type Queue struct{ rdb *redis.Client }

func New(url string) (*Queue, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, err
	}
	return &Queue{rdb: redis.NewClient(opt)}, nil
}

func (q *Queue) Ping(ctx context.Context) error { return q.rdb.Ping(ctx).Err() }

func (q *Queue) Close() error { return q.rdb.Close() }

// Push encola un id de escaneo.
func (q *Queue) Push(ctx context.Context, id string) error {
	return q.rdb.LPush(ctx, key, id).Err()
}

// Pop espera hasta timeout por un id; devuelve "" si no llegó ninguno.
func (q *Queue) Pop(ctx context.Context, timeout time.Duration) (string, error) {
	res, err := q.rdb.BRPop(ctx, timeout, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return res[1], nil
}
