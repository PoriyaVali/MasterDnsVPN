// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package mlq

import (
	"math/bits"
	"sync"
	"sync/atomic"
)

const mlqMaxFreeNodes = 256

type mlqNode[T any] struct {
	prev *mlqNode[T]
	next *mlqNode[T]
	key  uint64
	item T
}

type PriorityQueue[T any] struct {
	head *mlqNode[T]
	tail *mlqNode[T]
	len  int
}

func (q *PriorityQueue[T]) pushBack(n *mlqNode[T]) {
	n.prev = q.tail
	n.next = nil
	if q.tail != nil {
		q.tail.next = n
	} else {
		q.head = n
	}
	q.tail = n
	q.len++
}

func (q *PriorityQueue[T]) remove(n *mlqNode[T]) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		q.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		q.tail = n.prev
	}
	n.prev = nil
	n.next = nil
	q.len--
}

type censusEntry[T any] struct {
	priority int
	node     *mlqNode[T]
}

// MultiLevelQueue is a thread-safe, multi-priority queue.
// Lower priority numbers are higher priority.
type MultiLevelQueue[T any] struct {
	mu sync.RWMutex

	queues    [6]PriorityQueue[T]
	bitmask   uint16
	fastSize  atomic.Int32
	freeHead  *mlqNode[T]
	freeCount int

	// O(1) existence and direct removal by key.
	census map[uint64]censusEntry[T]
}

// mlqCensusHint caps the census map's initial size. The map grows as items
// arrive; sizing it for the whole window up front cost ~10 KB on every
// server stream, most of which never queue more than a few packets at once.
const mlqCensusHint = 16

func New[T any](initialCapacity int) *MultiLevelQueue[T] {
	return &MultiLevelQueue[T]{
		census: make(map[uint64]censusEntry[T], min(initialCapacity, mlqCensusHint)),
	}
}

func (m *MultiLevelQueue[T]) allocNodeLocked(key uint64, item T) *mlqNode[T] {
	if n := m.freeHead; n != nil {
		m.freeHead = n.next
		m.freeCount--
		n.prev = nil
		n.next = nil
		n.key = key
		n.item = item
		return n
	}
	return &mlqNode[T]{key: key, item: item}
}

func (m *MultiLevelQueue[T]) releaseNodeLocked(n *mlqNode[T]) {
	var zero T
	n.item = zero
	n.key = 0
	n.prev = nil
	if m.freeCount < mlqMaxFreeNodes {
		n.next = m.freeHead
		m.freeHead = n
		m.freeCount++
		return
	}
	n.next = nil
}

func (m *MultiLevelQueue[T]) Push(priority int, key uint64, item T) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.census[key]; exists {
		return false
	}

	if priority < 0 || priority >= len(m.queues) {
		priority = 3
	}

	node := m.allocNodeLocked(key, item)
	m.queues[priority].pushBack(node)
	m.census[key] = censusEntry[T]{
		priority: priority,
		node:     node,
	}
	m.bitmask |= (1 << uint(priority))
	m.fastSize.Add(1)
	return true
}

func (m *MultiLevelQueue[T]) Pop() (T, int, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.popLocked()
}

func (m *MultiLevelQueue[T]) Peek() (T, int, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var zero T
	if m.bitmask == 0 {
		return zero, 0, false
	}

	tempMask := m.bitmask
	for tempMask != 0 {
		priority := bits.TrailingZeros16(tempMask)
		if front := m.queues[priority].head; front != nil {
			return front.item, priority, true
		}
		tempMask &= ^(1 << uint(priority))
	}

	return zero, 0, false
}

func (m *MultiLevelQueue[T]) popLocked() (T, int, bool) {
	var zero T
	for m.bitmask != 0 {
		priority := bits.TrailingZeros16(m.bitmask)
		q := &m.queues[priority]
		front := q.head
		if front == nil {
			m.bitmask &= ^(1 << uint(priority))
			continue
		}

		item := front.item
		key := front.key
		q.remove(front)
		delete(m.census, key)
		m.releaseNodeLocked(front)
		m.fastSize.Add(-1)
		if q.len == 0 {
			m.bitmask &= ^(1 << uint(priority))
		}
		return item, priority, true
	}

	return zero, 0, false
}

func (m *MultiLevelQueue[T]) Get(key uint64) (T, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var zero T
	entry, exists := m.census[key]
	if !exists || entry.node == nil {
		return zero, false
	}
	return entry.node.item, true
}

func (m *MultiLevelQueue[T]) RemoveByKey(key uint64) (T, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var zero T
	entry, exists := m.census[key]
	if !exists || entry.node == nil || entry.priority < 0 || entry.priority >= len(m.queues) {
		return zero, false
	}

	item := entry.node.item
	q := &m.queues[entry.priority]
	q.remove(entry.node)
	delete(m.census, key)
	m.releaseNodeLocked(entry.node)
	m.fastSize.Add(-1)
	if q.len == 0 {
		m.bitmask &= ^(1 << uint(entry.priority))
	}
	return item, true
}

func (m *MultiLevelQueue[T]) Count(priority int) int {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if priority < 0 || priority >= len(m.queues) {
		return 0
	}
	return m.queues[priority].len
}

func (m *MultiLevelQueue[T]) Size() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.census)
}

func (m *MultiLevelQueue[T]) FastSize() int {
	if m == nil {
		return 0
	}
	return int(m.fastSize.Load())
}

func (m *MultiLevelQueue[T]) Clear(callback func(T)) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i := range m.queues {
		q := &m.queues[i]
		for node := q.head; node != nil; {
			next := node.next
			if callback != nil {
				callback(node.item)
			}
			m.releaseNodeLocked(node)
			node = next
		}
		q.head = nil
		q.tail = nil
		q.len = 0
	}
	clear(m.census)
	m.bitmask = 0
	m.fastSize.Store(0)
}

func (m *MultiLevelQueue[T]) HighestPriority() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.bitmask == 0 {
		return -1
	}
	return bits.TrailingZeros16(m.bitmask)
}

func (m *MultiLevelQueue[T]) PopIf(priority int, predicate func(T) bool, keyExtractor func(T) uint64) (T, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var zero T
	if m.bitmask == 0 || priority < 0 || priority >= len(m.queues) {
		return zero, false
	}
	if (m.bitmask & (1 << uint(priority))) == 0 {
		return zero, false
	}

	q := &m.queues[priority]
	front := q.head
	if front == nil {
		m.bitmask &= ^(1 << uint(priority))
		return zero, false
	}

	if predicate != nil && !predicate(front.item) {
		return zero, false
	}

	item := front.item
	key := front.key
	q.remove(front)
	delete(m.census, key)
	m.releaseNodeLocked(front)
	m.fastSize.Add(-1)
	if q.len == 0 {
		m.bitmask &= ^(1 << uint(priority))
	}
	return item, true
}

func (m *MultiLevelQueue[T]) PopAnyIf(maxPriority int, predicate func(T) bool, keyExtractor func(T) uint64) (T, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var zero T
	if m.bitmask == 0 {
		return zero, false
	}

	tempMask := m.bitmask
	for tempMask != 0 {
		priority := bits.TrailingZeros16(tempMask)
		if priority > maxPriority {
			break
		}

		q := &m.queues[priority]
		for node := q.head; node != nil; node = node.next {
			if predicate != nil && !predicate(node.item) {
				continue
			}

			item := node.item
			key := node.key
			q.remove(node)
			delete(m.census, key)
			m.releaseNodeLocked(node)
			m.fastSize.Add(-1)
			if q.len == 0 {
				m.bitmask &= ^(1 << uint(priority))
			}
			return item, true
		}

		tempMask &= ^(1 << uint(priority))
	}

	return zero, false
}
