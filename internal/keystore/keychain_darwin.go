//go:build darwin && cgo

package keystore

import (
	"errors"
	"fmt"

	"github.com/keybase/go-keychain"
)

// keychainLabel is the human-visible name of the Keychain item.
const keychainLabel = "warded master key"

func newPlatform(account string) KeyStore { return newKeychainStore(Service, account) }

// keychainStore keeps the key as a macOS generic password that is never
// synchronised to iCloud Keychain. Its access control list lets this binary
// read it without a prompt; other applications must ask the user.
//
// Limitation: go-keychain does not set kSecUseDataProtectionKeychain (that
// needs a signed binary with a keychain-access-groups entitlement), so the
// item lives in the file-based login keychain, where the "when unlocked,
// this device only" accessibility attribute is ignored. login.keychain-db
// is included in Time Machine backups and copied by Migration Assistant,
// protected by the login password: a backup holding both the data
// directory and the login keychain is only as strong as that password.
type keychainStore struct {
	service, account string
}

func newKeychainStore(service, account string) *keychainStore {
	return &keychainStore{service: service, account: account}
}

func (k *keychainStore) query() keychain.Item {
	q := keychain.NewItem()
	q.SetSecClass(keychain.SecClassGenericPassword)
	q.SetService(k.service)
	q.SetAccount(k.account)
	return q
}

func (k *keychainStore) Load() ([]byte, error) {
	// Count the matching items first (attributes only: data cannot be
	// requested for several items at once on macOS). Another keychain
	// earlier in the search list could hold an item with the same service
	// and account, planted by another process: refuse to choose.
	all := k.query()
	all.SetMatchLimit(keychain.MatchLimitAll)
	all.SetReturnAttributes(true)
	found, err := keychain.QueryItem(all)
	if err != nil {
		return nil, mapKeychainErr(err)
	}
	if len(found) > 1 {
		return nil, fmt.Errorf("keystore: %d keychain items named %s / %s exist; warded cannot tell which one it created. "+
			"Open Keychain Access, keep only the one in your login keychain, and try again", len(found), k.service, k.account)
	}
	q := k.query()
	q.SetMatchLimit(keychain.MatchLimitOne)
	q.SetReturnData(true)
	res, err := keychain.QueryItem(q)
	if err != nil {
		return nil, mapKeychainErr(err)
	}
	if len(res) == 0 {
		return nil, ErrNotFound
	}
	key := res[0].Data
	if err := checkKey(key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

func (k *keychainStore) Store(key []byte) error {
	if err := checkKey(key); err != nil {
		return err
	}
	item := keychain.NewGenericPassword(k.service, k.account, keychainLabel, key, "")
	item.SetSynchronizable(keychain.SynchronizableNo)
	item.SetAccessible(keychain.AccessibleWhenUnlockedThisDeviceOnly)
	err := keychain.AddItem(item)
	if errors.Is(err, keychain.ErrorDuplicateItem) {
		// Updating an existing item keeps its access control list, which
		// may have been set by whoever created it (e.g. "any application
		// may read" with `security add-generic-password -A`). Replace the
		// item so that it gets the ACL of an item this binary creates.
		if derr := k.Delete(); derr != nil {
			return derr
		}
		err = keychain.AddItem(item)
	}
	if err != nil {
		return mapKeychainErr(err)
	}
	return nil
}

func (k *keychainStore) Delete() error {
	err := keychain.DeleteItem(k.query())
	if err == nil || errors.Is(err, keychain.ErrorItemNotFound) {
		return nil
	}
	return mapKeychainErr(err)
}

func (k *keychainStore) Backend() string { return "macos-keychain" }

func mapKeychainErr(err error) error {
	var kerr keychain.Error
	if !errors.As(err, &kerr) {
		return fmt.Errorf("keystore: keychain: %w", err)
	}
	switch kerr {
	case keychain.ErrorItemNotFound:
		return ErrNotFound
	case keychain.ErrorNotAvailable, keychain.ErrorInteractionNotAllowed,
		keychain.ErrorAuthFailed, keychain.ErrorUserCanceled,
		keychain.ErrorNoSuchKeychain, keychain.ErrorInvalidKeychain,
		keychain.ErrorNoAccessForItem:
		return unavailable(kerr)
	default:
		return fmt.Errorf("keystore: keychain: %w", kerr)
	}
}
