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
	key, err := k.loadData()
	if err != nil {
		return nil, err
	}
	if err := checkKey(key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

// loadData returns the data of the item, refusing to choose between
// several matching items.
func (k *keychainStore) loadData() ([]byte, error) {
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
	return res[0].Data, nil
}

func (k *keychainStore) Store(key []byte) error {
	if err := checkKey(key); err != nil {
		return err
	}
	return k.storeData(key, keychainLabel)
}

// storeData creates the item with data, replacing any existing one.
func (k *keychainStore) storeData(data []byte, label string) error {
	item := keychain.NewGenericPassword(k.service, k.account, label, data, "")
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

func newPlatformSecret(account string) SecretStore {
	return &keychainSecret{item: newKeychainStore(Service, account)}
}

// keychainSecret keeps a variable-length secret as a generic password
// with the same attributes as the master key: never synchronised, this
// device only, readable without a prompt by this binary only.
type keychainSecret struct {
	item *keychainStore
}

func (k *keychainSecret) Load() ([]byte, error) {
	b, err := k.item.loadData()
	if err != nil {
		return nil, err
	}
	if err := checkSecret(b); err != nil {
		clear(b)
		return nil, err
	}
	return b, nil
}

// Store creates the item, or updates the existing one in place
// (saveSecret): unlike the master key, a secret item is never deleted and
// added again, so a failed or interrupted save cannot lose the owner seed.
// The item keeps the access control list it was created with, so a new key
// goes through Create.
func (k *keychainSecret) Store(b []byte) error {
	if err := checkSecret(b); err != nil {
		return err
	}
	return saveSecret(k.writer(), b)
}

// Create adds the item, with the access control list of an item this
// binary creates. An item that exists, whatever its list, is left alone.
func (k *keychainSecret) Create(b []byte) error {
	if err := checkSecret(b); err != nil {
		return err
	}
	return k.writer().add(b)
}

func (k *keychainSecret) writer() keychainWriter {
	return keychainWriter{k: k.item, label: secretLabel(k.item.account)}
}

// keychainWriter is the itemWriter of a keychain item.
type keychainWriter struct {
	k     *keychainStore
	label string
}

func (w keychainWriter) add(data []byte) error {
	item := keychain.NewGenericPassword(w.k.service, w.k.account, w.label, data, "")
	item.SetSynchronizable(keychain.SynchronizableNo)
	item.SetAccessible(keychain.AccessibleWhenUnlockedThisDeviceOnly)
	err := keychain.AddItem(item)
	if errors.Is(err, keychain.ErrorDuplicateItem) {
		return ErrExists
	}
	if err != nil {
		return mapKeychainErr(err)
	}
	return nil
}

func (w keychainWriter) count() (int, error) {
	all := w.k.query()
	all.SetMatchLimit(keychain.MatchLimitAll)
	all.SetReturnAttributes(true)
	found, err := keychain.QueryItem(all)
	if err != nil {
		return 0, mapKeychainErr(err)
	}
	return len(found), nil
}

func (w keychainWriter) update(data []byte) error {
	upd := keychain.NewItem()
	upd.SetData(data)
	if err := keychain.UpdateItem(w.k.query(), upd); err != nil {
		return mapKeychainErr(err)
	}
	return nil
}

func (k *keychainSecret) Delete() error { return k.item.Delete() }

func (k *keychainSecret) Backend() string { return k.item.Backend() }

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
