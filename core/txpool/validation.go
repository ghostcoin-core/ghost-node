// Copyright 2023 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package txpool

import (
	"fmt"
	"math"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params/ghost"
	"github.com/ethereum/go-ethereum/params/types/ctypes"
	"github.com/ethereum/go-ethereum/params/vars"
)

// ValidationOptions define certain differences between transaction validation
// across the different pools without having to duplicate those checks.
type ValidationOptions struct {
	Config ctypes.ChainConfigurator // Chain configuration to selectively validate based on current fork rules

	MaxSize uint64   // Maximum size of a transaction that the caller can meaningfully handle
	MinTip  *big.Int // Minimum gas tip needed to allow a transaction into the caller pool

	// AcceptGhostAccount accepts account transactions (type 0x52), the only
	// type a pool validated here takes. The caller's signer must then come
	// from types.NewGhostAccountSigner.
	AcceptGhostAccount bool

	// ProofTxs lets an account transaction above MaxSize, and above
	// ghost.AccountTxMaxBytes, through provisionally when it has the shape
	// of a proof-carrying transaction and is at most ghost.ProofTxMaxBytes
	// (CheckProofTxSize). The state checks then take or refuse it
	// (ValidationOptionsWithState.ProofTxs).
	ProofTxs bool
}

// ValidateTransaction is a helper method to check whether a transaction is valid
// according to the consensus rules, but does not check state-dependent validation
// (balance, nonce, etc).
//
// This check is public to allow different transaction pools to check the basic
// rules without duplicating code and running the risk of missed updates.
//
// Only account transactions (type 0x52) pass: the secp256k1 types are refused
// by their type byte on every chain (types.CheckTxType), before any other
// check, and the reveals have a pool of their own. For an account transaction
// only the cheap part of the sender checks runs here; its signature is
// verified last, by ValidateTransactionWithState.
func ValidateTransaction(tx *types.Transaction, head *types.Header, signer types.Signer, opts *ValidationOptions) error {
	// Ensure transactions not implemented by the calling pool are rejected
	if err := types.CheckTxType(tx); err != nil {
		return fmt.Errorf("%w: refused by this pool", err)
	}
	if tx.Type() != types.GhostAccountTxType || !opts.AcceptGhostAccount {
		return fmt.Errorf("%w: tx type %v not supported by this pool", core.ErrTxTypeNotSupported, tx.Type())
	}
	// Before performing any expensive validations, sanity check that the tx is
	// smaller than the maximum limit the pool can meaningfully handle. A
	// proof-carrying transaction has a size class of its own, up to
	// ghost.ProofTxMaxBytes; above it a transaction is dropped unread.
	if tx.Size() > opts.MaxSize {
		if !opts.ProofTxs || !IsProofTxClass(tx) {
			return fmt.Errorf("%w: transaction size %v, limit %v", ErrOversizedData, tx.Size(), opts.MaxSize)
		}
		if err := CheckProofTxSize(tx); err != nil {
			return err
		}
	}
	// Ensure only transactions that have been enabled are accepted
	if !opts.Config.IsEnabled(opts.Config.GetEIP2565Transition, head.Number) {
		return fmt.Errorf("%w: type %d rejected, pool not yet in Berlin", core.ErrTxTypeNotSupported, tx.Type())
	}
	// Check whether the init code size has been exceeded
	isEIP3860 := opts.Config.IsEnabledByTime(opts.Config.GetEIP3860TransitionTime, &head.Time) ||
		opts.Config.IsEnabled(opts.Config.GetEIP3860Transition, head.Number)
	if isEIP3860 && tx.To() == nil && uint64(len(tx.Data())) > vars.MaxInitCodeSize {
		return fmt.Errorf("%w: code size %v, limit %v", core.ErrMaxInitCodeSizeExceeded, len(tx.Data()), vars.MaxInitCodeSize)
	}
	// Transactions can't be negative. This may never happen using RLP decoded
	// transactions but may occur for transactions created using the RPC.
	if tx.Value().Sign() < 0 {
		return ErrNegativeValue
	}
	// Ensure the transaction doesn't exceed the current block limit gas
	if head.GasLimit < tx.Gas() {
		return ErrGasLimit
	}
	// Sanity check for extremely large numbers (supported by RLP or RPC)
	if tx.GasFeeCap().BitLen() > 256 {
		return core.ErrFeeCapVeryHigh
	}
	if tx.GasTipCap().BitLen() > 256 {
		return core.ErrTipVeryHigh
	}
	// Ensure gasFeeCap is greater than or equal to gasTipCap
	if tx.GasFeeCapIntCmp(tx.GasTipCap()) < 0 {
		return core.ErrTipAboveFeeCap
	}
	// Make sure the transaction is signed properly: check the scheme, the key
	// and signature lengths and the chain ID and derive the sender; the
	// signature is verified after the state checks.
	if _, err := types.GhostAccountAddress(signer, tx); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSender, err)
	}
	// Ensure the transaction has more gas than the bare minimum needed to cover
	// the transaction metadata
	intrGas, err := core.IntrinsicGas(tx.Data(), tx.AccessList(), tx.To() == nil, true, opts.Config.IsEnabled(opts.Config.GetEIP2028Transition, head.Number), isEIP3860)
	if err != nil {
		return err
	}
	extraGas, err := core.GhostAccountExtraIntrinsicGas(tx)
	if err != nil {
		return err
	}
	if intrGas > math.MaxUint64-extraGas {
		return core.ErrGasUintOverflow
	}
	intrGas += extraGas
	if to := tx.To(); to != nil && ghost.IsCommitEntry(*to) {
		if intrGas > math.MaxUint64-ghost.CommitExecutionGas {
			return core.ErrGasUintOverflow
		}
		intrGas += ghost.CommitExecutionGas
	}
	if tx.Gas() < intrGas {
		return fmt.Errorf("%w: gas %v, minimum needed %v", core.ErrIntrinsicGas, tx.Gas(), intrGas)
	}
	// A commit or data commit whose data or value the chain refuses can never
	// run: refuse it now, with the reason execution would give.
	if err := ValidateCommit(tx); err != nil {
		return err
	}
	// Ensure the gasprice is high enough to cover the requirement of the calling pool
	if tx.GasTipCapIntCmp(opts.MinTip) < 0 {
		return fmt.Errorf("%w: gas tip cap %v, minimum needed %v", ErrUnderpriced, tx.GasTipCap(), opts.MinTip)
	}
	return nil
}

// ValidateCommit runs, on a transaction sent to the coin or the data commit
// entry address, the checks of its data and value that need no state, the
// ones every execution of it runs first: the data is 430 bytes of version 3
// (ghostpriv.ErrCommitData), F is not zero (ghostpriv.ErrCommitZeroF), and the
// value is between 1 and V_MAX for a commit (ghostpriv.ErrCommitAmount) or
// the data reserve for a data commit (ghostpriv.ErrDataCommitValue). A
// transaction that fails one of them is never mined, so the pool refuses it
// with ErrInvalidCommit wrapping the same error. Any other transaction passes.
func ValidateCommit(tx *types.Transaction) error {
	to := tx.To()
	if to == nil || !ghost.IsCommitEntry(*to) {
		return nil
	}
	var err error
	if *to == ghost.DataCommitEntryAddress {
		_, err = ghostpriv.ParseDataCommit(tx.Data(), tx.Value())
	} else {
		_, err = ghostpriv.ParseCommit(tx.Data(), tx.Value())
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCommit, err)
	}
	return nil
}

// ValidationOptionsWithState define certain differences between stateful transaction
// validation across the different pools without having to duplicate those checks.
type ValidationOptionsWithState struct {
	State *state.StateDB // State database to check nonces and balances against

	// FirstNonceGap is an optional callback to retrieve the first nonce gap in
	// the list of pooled transactions of a specific account. If this method is
	// set, nonce gaps will be checked and forbidden. If this method is not set,
	// nonce gaps will be ignored and permitted.
	FirstNonceGap func(addr common.Address) uint64

	// UsedAndLeftSlots is a mandatory callback to retrieve the number of tx slots
	// used and the number still permitted for an account. New transactions will
	// be rejected once the number of remaining slots reaches zero.
	UsedAndLeftSlots func(addr common.Address) (int, int)

	// ExistingExpenditure is a mandatory callback to retrieve the cumulative
	// cost of the already pooled transactions to check for overdrafts.
	ExistingExpenditure func(addr common.Address) *big.Int

	// ExistingCost is a mandatory callback to retrieve an already pooled
	// transaction's cost with the given nonce to check for overdrafts.
	ExistingCost func(addr common.Address, nonce uint64) *big.Int

	// SkipAccountSignature runs every check of an account transaction but the
	// signature's, for a pool that verifies the signature afterwards, on its
	// SigVerifier.
	SkipAccountSignature bool

	// ProofTxs refuses, with ErrOversizedData, an account transaction above
	// ghost.AccountTxMaxBytes whose to is not a frozen policy created before
	// the block of NextBlock (CheckProofTxState), after the nonce and
	// balance checks and before the signature. The proof itself is checked
	// after the signature, by the pool, on its ProofGate.
	ProofTxs  bool
	NextBlock uint64
}

// ValidateTransactionWithState is a helper method to check whether a transaction
// is valid according to the pool's internal state checks (balance, nonce, gaps).
//
// This check is public to allow different transaction pools to check the stateful
// rules without duplicating code and running the risk of missed updates.
//
// The signature of an account transaction (type 0x52) is verified here, after
// every other check has passed.
func ValidateTransactionWithState(tx *types.Transaction, signer types.Signer, opts *ValidationOptionsWithState) error {
	// Only account transactions pass ValidateTransaction; refuse anything else
	// again by its type byte.
	if err := types.CheckTxType(tx); err != nil {
		return fmt.Errorf("%w: refused by this pool", err)
	}
	// The sender derived from the public key, not yet verified. A reveal has
	// no sender and is refused here.
	from, err := types.GhostAccountAddress(signer, tx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSender, err)
	}
	// No code at the sender (EIP-3607).
	if codeHash := opts.State.GetCodeHash(from); codeHash != (common.Hash{}) && codeHash != types.EmptyCodeHash {
		return fmt.Errorf("%w: address %v, codehash: %s", core.ErrSenderNoEOA, from.Hex(), codeHash)
	}
	// Ensure the transaction adheres to nonce ordering
	next := opts.State.GetNonce(from)
	if next > tx.Nonce() {
		return fmt.Errorf("%w: next nonce %v, tx nonce %v", core.ErrNonceTooLow, next, tx.Nonce())
	}
	// Ensure the transaction doesn't produce a nonce gap in pools that do not
	// support arbitrary orderings
	if opts.FirstNonceGap != nil {
		if gap := opts.FirstNonceGap(from); gap < tx.Nonce() {
			return fmt.Errorf("%w: tx nonce %v, gapped nonce %v", core.ErrNonceTooHigh, tx.Nonce(), gap)
		}
	}
	// Ensure the transactor has enough funds to cover the transaction costs
	var (
		balance = opts.State.GetBalance(from).ToBig()
		cost    = tx.Cost()
	)
	if balance.Cmp(cost) < 0 {
		return fmt.Errorf("%w: balance %v, tx cost %v, overshot %v", core.ErrInsufficientFunds, balance, cost, new(big.Int).Sub(cost, balance))
	}
	// Ensure the transactor has enough funds to cover for replacements or nonce
	// expansions without overdrafts
	spent := opts.ExistingExpenditure(from)
	if prev := opts.ExistingCost(from, tx.Nonce()); prev != nil {
		bump := new(big.Int).Sub(cost, prev)
		need := new(big.Int).Add(spent, bump)
		if balance.Cmp(need) < 0 {
			return fmt.Errorf("%w: balance %v, queued cost %v, tx bumped %v, overshot %v", core.ErrInsufficientFunds, balance, spent, bump, new(big.Int).Sub(need, balance))
		}
	} else {
		need := new(big.Int).Add(spent, cost)
		if balance.Cmp(need) < 0 {
			return fmt.Errorf("%w: balance %v, queued cost %v, tx cost %v, overshot %v", core.ErrInsufficientFunds, balance, spent, cost, new(big.Int).Sub(need, balance))
		}
		// Transaction takes a new nonce value out of the pool. Ensure it doesn't
		// overflow the number of permitted transactions from a single account
		// (i.e. max cancellable via out-of-bound transaction).
		if used, left := opts.UsedAndLeftSlots(from); left <= 0 {
			return fmt.Errorf("%w: pooled %d txs", ErrAccountLimitExceeded, used)
		}
	}
	// A transaction of the proof-carrying size class must be sent to a
	// policy callable from the next block.
	if opts.ProofTxs {
		if err := CheckProofTxState(tx, opts.State, opts.NextBlock); err != nil {
			return err
		}
	}
	// Verify the signature of an account transaction last, the most
	// expensive check. The sender is cached in the transaction.
	if !opts.SkipAccountSignature {
		if _, err := types.Sender(signer, tx); err != nil {
			return fmt.Errorf("%w: %w", ErrSignatureFailed, err)
		}
	}
	return nil
}
