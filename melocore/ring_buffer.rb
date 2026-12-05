module Melocore
  class RecordSizeError < RuntimeError
  end

  # Outside Linux's -errno range. Returning it from the sample callback
  # advances the consumer by one record and returns control to Ruby.
  SAMPLE_READY = -4096

  ffi_callback :ring_sample, [:ptr, :ptr, :size_t], :int
  ffi_func :ring_buffer__new, [:int, :ring_sample, :ptr, :ptr], :ptr
  ffi_func :ring_buffer__poll, [:ptr, :int], :int, blocking: true
  ffi_func :ring_buffer__consume, [:ptr], :int
  ffi_func :ring_buffer__free, [:ptr], :void
end

# libbpf invokes the callback synchronously on the polling thread. Copy the
# sample before returning its space to the producer. Yield outside libbpf so
# break and exceptions leave every subsequent record in the kernel ring.
def melocore_ring_sample(_ctx, data, size)
  bytes = if size.zero?
            "".b
          else
            buffer = IO::Buffer.new(size)
            Melocore.memcpy(buffer, data, size)
            buffer.get_string(0, size)
          end
  Thread.current[:melocore_ring_sample] = bytes
  Melocore::SAMPLE_READY
end

class MelocoreRingBuffer
  attr_reader :name

  def initialize(session, name, capacity)
    @session = session
    @name = name
    @capacity = capacity
    @handle = nil
    @closed = false
    @mutex = Mutex.new
  end

  def close
    @mutex.synchronize do
      @closed = true
      Melocore.ring_buffer__free(@handle) if @handle != nil
      @handle = nil
    end
    @session.ring_registry.unregister(self)
  end

  def open_ring_buffer(&handler)
    raise ArgumentError, "open_ring_buffer requires a block" unless handler
    @mutex.synchronize do
      raise Melocore::StateError, "ring buffer is closed" if @closed
      @session.ring_registry.register(self, map_fd, handler)
    end
    self
  end

  def poll(timeout_ms: 100)
    raise ArgumentError, "poll requires a block" unless block_given?
    unless timeout_ms.is_a?(Integer) && timeout_ms.between?(0, 0x7fffffff)
      raise ArgumentError, "timeout_ms must be a nonnegative C int"
    end
    count = 0
    # Bound a single poll even if producers continuously refill the ring.
    # Every record, including an empty one, occupies at least eight bytes.
    while count < @capacity / 8
      record = read_record(count.zero? ? timeout_ms : 0)
      break if record.nil?
      count += 1
      yield record
    end
    count
  end

  def each_record
    raise ArgumentError, "each_record requires a block" unless block_given?
    loop do
      poll { |record| yield record }
    end
  end

  private

  def map_fd
    fd = Melocore.bpf_map__fd(@session.loaded_map(@name))
    Melocore.check("fd #{@name}", fd)
    fd
  end

  def read_record(timeout)
    @mutex.synchronize do
      raise Melocore::StateError, "ring buffer is closed" if @closed
      if @handle == nil
        @handle = Melocore.ring_buffer__new(map_fd, method(:melocore_ring_sample), nil, nil)
        Melocore.check("open ring buffer #{@name}", Melocore.libbpf_get_error(@handle))
      end
      rc = if timeout.zero?
             Melocore.ring_buffer__consume(@handle)
           else
             Melocore.ring_buffer__poll(@handle, timeout)
           end
      if rc == Melocore::SAMPLE_READY
        record = Thread.current[:melocore_ring_sample]
        Thread.current[:melocore_ring_sample] = nil
        record
      else
        Melocore.check("poll #{@name}", rc)
        nil
      end
    end
  end
end

# Both views borrow the session's reader, so registration and close always
# operate on the same subscription and native handle.
module MelocoreRingView
  def initialize(reader)
    @reader = reader
  end

  def close
    @reader.close
  end

  def poll(timeout_ms: 100)
    raise ArgumentError, "poll requires a block" unless block_given?
    @reader.poll(timeout_ms: timeout_ms) { |bytes| yield decode(bytes) }
  end

  def each_record
    raise ArgumentError, "each_record requires a block" unless block_given?
    @reader.each_record { |bytes| yield decode(bytes) }
  end

  def open_ring_buffer(&handler)
    raise ArgumentError, "open_ring_buffer requires a block" unless handler
    @reader.open_ring_buffer { |bytes| handler.call(decode(bytes)) }
    self
  end
end
