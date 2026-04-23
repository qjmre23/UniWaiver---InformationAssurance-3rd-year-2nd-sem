package main

import "golang.org/x/crypto/bcrypt"

func ensureSeedUsers(store *Store) error {
	snapshot := store.Snapshot()
	for _, user := range snapshot.Users {
		if user.Username == "admin" && user.PasswordHash != "" {
			return nil
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte("1234"), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	return store.Update(func(state *AppState) error {
		for _, user := range state.Users {
			if user.Username == "admin" && user.PasswordHash != "" {
				return nil
			}
		}

		timestamp := nowString()
		state.Users = append([]User{{
			Username:     "admin",
			Email:        "admin@unwaiver.local",
			PasswordHash: string(hash),
			CreatedAt:    timestamp,
			UpdatedAt:    timestamp,
		}}, state.Users...)

		return nil
	})
}
