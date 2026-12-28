module Melocore
  ffi_func :poll, [:ptr, :ulong, :int], :int, blocking: true
  ffi_func :__errno_location, [], :ptr
  ffi_read_i32 :read_errno, 0
end

class MelocoreRingSubscription
  attr_reader :fd

  def initialize(reader, fd, handler)
    @reader = reader
    @fd = fd
    @handler = handler
  end

  def consume
    @reader.poll(timeout_ms: 0) { |record| @handler.call(record) }
  end
end

# Readers and registrations belong to one BPF object, including when the
# generated maps accessor creates a fresh Ruby wrapper on each call.
class MelocoreRingRegistry
  def initialize
    @readers = {}
    @subscriptions = {}
    @mutex = Mutex.new
    @waiters = []
    @idle = ConditionVariable.new
    @closed = false
  end

  def fetch(session, name, capacity)
    @mutex.synchronize do
      raise Melocore::StateError, "object is closed" if @closed
      @readers[name] ||= MelocoreRingBuffer.new(session, name, capacity)
    end
  end

  def register(reader, fd, handler)
    @mutex.synchronize do
      raise Melocore::StateError, "object is closed" if @closed
      @subscriptions[reader] = MelocoreRingSubscription.new(reader, fd, handler)
      wake_waiters
    end
  end

  def unregister(reader)
    @mutex.synchronize { wake_waiters if @subscriptions.delete(reader) }
  end

  def close
    readers = @mutex.synchronize do
      @closed = true
      wake_waiters
      @idle.wait(@mutex) until @waiters.empty?
      @readers.values
    end
    readers.each { |reader| reader.close }
  end

  def poll(timeout_ms)
    unless timeout_ms.is_a?(Integer) && timeout_ms.between?(-1, 0x7fffffff)
      raise ArgumentError, "timeout_ms must be -1 or a nonnegative C int"
    end
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout_ms / 1000.0
    while true
      result = with_ring_wait do |rings, signal_fd|
        poll_ready(rings, signal_fd, timeout_ms, deadline)
      end
      return result.sum { |subscription| subscription.consume } if result
      return 0 if timeout_ms >= 0 && Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
    end
  end

  def consume
    snapshot = @mutex.synchronize { subscriptions }
    # Spinel can infer void for a trailing sum when only the interpreter
    # calls consume. Keep the count visible at the native boundary.
    total = 0
    snapshot.each { |subscription| total += subscription.consume }
    total
  end

  private

  def subscriptions
    raise Melocore::StateError, "object is closed" if @closed
    raise Melocore::StateError, "no open ring buffers" if @subscriptions.empty?
    @subscriptions.values
  end

  def wake_waiters
    @waiters.each { |writer| writer.close unless writer.closed? }
  end

  # The pipe wakes poll(2) when its descriptor set changes. The session keeps
  # the borrowed map descriptors alive until all native waits have returned.
  def with_ring_wait
    signal, writer = IO.pipe
    begin
      rings = @mutex.synchronize do
        @waiters << writer
        subscriptions
      end
      yield rings, signal.fileno
    ensure
      @mutex.synchronize do
        @waiters.delete(writer)
        @idle.broadcast if @waiters.empty?
        writer.close unless writer.closed?
        signal.close
      end
    end
  end

  def poll_ready(rings, signal_fd, timeout_ms, deadline)
    # Linux struct pollfd is { int fd; short events; short revents; }.
    # Slot zero wakes this wait if another thread registers a ring or closes.
    fds = IO::Buffer.new(8 * (rings.size + 1))
    fds.set_value(:s32, 0, signal_fd)
    fds.set_value(:s16, 4, 1) # POLLIN
    rings.each_with_index do |subscription, index|
      offset = (index + 1) * 8
      fds.set_value(:s32, offset, subscription.fd)
      fds.set_value(:s16, offset + 4, 1)
    end
    remaining = ((deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)) * 1000).ceil
    wait = timeout_ms == -1 ? -1 : remaining.clamp(0, timeout_ms)
    rc = Melocore.poll(fds, rings.size + 1, wait)
    if rc < 0
      errno = Melocore.read_errno(Melocore.__errno_location)
      Melocore.check("poll ring buffers", -errno) unless errno == 4 # EINTR
      nil
    elsif fds.get_value(:s16, 6) != 0
      nil # Refresh registrations, or observe the closed session.
    else
      ready = []
      rings.each_with_index do |subscription, index|
        ready << subscription unless fds.get_value(:s16, (index + 1) * 8 + 6).zero?
      end
      ready
    end
  end
end

class MelocoreRingBufferMaps
  def initialize(session)
    @session = session
  end

  def ring_buffer_poll(timeout_ms = -1)
    @session.ring_registry.poll(timeout_ms)
  end

  def ring_buffer_consume
    @session.ring_registry.consume
  end
end
