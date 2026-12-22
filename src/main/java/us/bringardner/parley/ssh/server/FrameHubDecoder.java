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

	private static final byte[] EMPTY = new byte[0];

	private final IFrameDecoder decoder;
	// received from the hub and not yet taken by the decoder; the hub calls from one thread at a time
	private byte[] held = EMPTY;

	FrameHubDecoder(IFrameDecoder decoder) {
		this.decoder = decoder;
	}

	@Override
	public HubFrame decode(byte[] data, int length) {
		ByteBuffer in = ByteBuffer.allocate(held.length+length);
		in.put(held).put(data, 0, length);
		in.flip();
		ByteBuffer frame;
		try {
			frame = decoder.decode(in);
		} catch (IOException e) {
			throw new UncheckedIOException(e);
		}
		if( frame == null ) {
			held = Arrays.copyOfRange(in.array(), in.position(), in.limit());
			return new HubFrame(NOTHING, length);
		}
		// the bytes after the frame stay in the hub, for whatever decoder is set next
		int taken = in.position()-held.length;
		held = EMPTY;
		return new HubFrame(frame, taken);
	}
}
