package us.bringardner.parley.ssh.server;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.util.Arrays;

import us.bringardner.parley.core.hub.HubDecoder;
import us.bringardner.parley.core.hub.HubFrame;
import us.bringardner.parley.net.nio.IFrameDecoder;

/**
 * Lets a hub connection read with an {@link IFrameDecoder}. Such a decoder may take part of a frame before
 * it has all of it (SSH's packet decoder reads the first block to learn the length), which a
 * {@link HubDecoder} can't say: here those reads are reported as a {@link #NOTHING} frame, and what the
 * decoder has not taken is kept for the next call.
 */
final class FrameHubDecoder implements HubDecoder {

	/** The message of a frame that only takes bytes from the hub: there is nothing to handle yet */
	static final Object NOTHING = new Object();

	/** A larger buffer is let go once it is empty, so an idle connection doesn't keep a big packet's memory */
	static final int KEEP = 64*1024;

	private static final byte[] EMPTY = new byte[0];

	private final IFrameDecoder decoder;
	// received from the hub and not yet taken by the decoder; the hub calls from one thread at a time
	private byte[] held = EMPTY;
	private int count;

	FrameHubDecoder(IFrameDecoder decoder) {
		this.decoder = decoder;
	}

	@Override
	public HubFrame decode(byte[] data, int length) {
		int before = count;
		ByteBuffer in;
		if( before == 0 ) {
			// nothing held: data is the hub's own copy, it can be read where it is
			in = ByteBuffer.wrap(data, 0, length);
		} else {
			append(data, length);
			in = ByteBuffer.wrap(held, 0, count);
		}
		ByteBuffer frame;
		try {
			frame = decoder.decode(in);
		} catch (IOException e) {
			throw new UncheckedIOException(e);
		}
		if( frame == null ) {
			keep(in);
			return new HubFrame(NOTHING, length);
		}
		// the bytes after the frame stay in the hub, for whatever decoder is set next
		int taken = in.position()-before;
		count = 0;
		if( held.length > KEEP ) {
			held = EMPTY;
		}
		return new HubFrame(frame, taken);
	}

	/** Add to what is held, growing by doubling so a large packet isn't copied again for every read */
	private void append(byte[] data, int length) {
		if( count+length > held.length ) {
			held = Arrays.copyOf(held, Math.max(count+length, held.length*2));
		}
		System.arraycopy(data, 0, held, count, length);
		count += length;
	}

	/** Hold what the decoder didn't take of in, which wraps either held or the hub's copy */
	private void keep(ByteBuffer in) {
		int rest = in.remaining();
		if( in.array() == held ) {
			if( in.position() > 0 ) {
				System.arraycopy(held, in.position(), held, 0, rest);
			}
			count = rest;
		} else {
			count = 0;
			append(Arrays.copyOfRange(in.array(), in.position(), in.limit()), rest);
		}
	}
}
