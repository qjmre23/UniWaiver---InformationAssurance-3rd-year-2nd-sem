package main

import "fmt"

func ErrNotFound(entity string) error {
    return fmt.Errorf("%s not found", entity)
}
