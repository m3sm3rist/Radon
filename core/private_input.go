package main

import (
	"errors"
	"io"
	"os"
)

func readPrivateInput(path string, limit int64) ([]byte, error) {
	if path == "-" {
		return readBoundedInput(os.Stdin, limit)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readBoundedInput(file, limit)
}

func readBoundedInput(input io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("configuration exceeds size limit")
	}
	return data, nil
}
