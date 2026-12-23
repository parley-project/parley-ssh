package us.bringardner.parley.ssh.server;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.core.hub.HubFrame;
import us.bringardner.parley.net.nio.IFrameDecoder;

public class FrameHubDecoderTest {

	/** A 4 byte length, taken as soon as it is there, then that many bytes (as SSH's packet decoder does) */
	private static final class LengthDecoder implements IFrameDecoder {
		private int length = -1;

		@Override
		public ByteBuffer decode(ByteBuffer in) throws IOException {
			if( length < 0 ) {
				if( in.remaining() < 4 ) {
					return null;
				}
				length = in.getInt();
			}
			if( in.remaining() < length ) {
				return null;
			}
			ByteBuffer frame = IFrameDecoder.copy(in, length);
			length = -1;
			return frame;
		}
	}

	/** Frames of many sizes, delivered in pieces of many sizes, come out as they went in */
	@Test
	public void framesInPieces() {
		Random random = new Random(7);
		int[] sizes = {1, 10, 3000, FrameHubDecoder.KEEP*3, 5, 70_000, 0, 200};
		List<byte[]> sent = new ArrayList<byte[]>();
		ByteArrayOutputStream stream = new ByteArrayOutputStream();
		for (int size : sizes) {
			byte[] frame = new byte[size];
			random.nextBytes(frame);
			sent.add(frame);
			stream.writeBytes(ByteBuffer.allocate(4).putInt(size).array());
			stream.writeBytes(frame);
		}
		byte[] all = stream.toByteArray();
		for (int piece : new int[] {1, 3, 1000, 16_384, all.length}) {
			FrameHubDecoder decoder = new FrameHubDecoder(new LengthDecoder());
			List<byte[]> got = new ArrayList<byte[]>();
			// what the hub holds: bytes that have arrived and haven't been consumed
			int start = 0;
			int end = 0;
			while( start < all.length ) {
				if( start == end ) {
					end = Math.min(all.length, end+piece);
				}
				byte[] copy = java.util.Arrays.copyOfRange(all, start, end);
				HubFrame f = decoder.decode(copy, copy.length);
				start += f.getConsumed();
				if( f.getMessage() != FrameHubDecoder.NOTHING ) {
					ByteBuffer b = (ByteBuffer) f.getMessage();
					byte[] frame = new byte[b.remaining()];
					b.get(frame);
					got.add(frame);
				}
			}
			assertEquals(sent.size(), got.size(), "frames with pieces of "+piece);
			for (int i = 0; i < sent.size(); i++) {
				assertArrayEquals(sent.get(i), got.get(i), "frame "+i+" with pieces of "+piece);
			}
		}
	}

	@Test
	public void bytesAfterAFrameStayWithTheHub() {
		FrameHubDecoder decoder = new FrameHubDecoder(new LengthDecoder());
		byte[] data = ByteBuffer.allocate(12).putInt(2).put((byte) 1).put((byte) 2).putInt(9).array();
		HubFrame f = decoder.decode(data, data.length);
		assertEquals(6, f.getConsumed());
		assertEquals(2, ((ByteBuffer) f.getMessage()).remaining());
	}
}
