package us.bringardner.parley.ssh.client;

import static us.bringardner.parley.ssh.TestFiles.fs;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Random;
import java.util.concurrent.TimeUnit;

import org.apache.sshd.common.keyprovider.KeyPairProvider;
import org.apache.sshd.server.SshServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.ssh.SshBuffer;
import us.bringardner.parley.ssh.SshConstants;
import us.bringardner.parley.ssh.SshException;
import us.bringardner.parley.ssh.algorithms.SshAlgorithms;
import us.bringardner.parley.ssh.algorithms.SshPublicKeys;
import us.bringardner.parley.logging.testing.ErrorsExpected;

/**
 * The client against an embedded Apache MINA SSHD server: every key exchange, host key,
 * cipher and MAC, strict key exchange, re-keying and host key checks.
 */
public class MinaInteropTest {

	private static SshServer sshd;
	private static int port;
	private static KeyPair rsa;
	private static KeyPair ec256;
	private static KeyPair ec384;
	private static KeyPair ec521;

	@TempDir
	File dir;

	private static KeyPair ec(String curve) throws Exception {
		KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
		g.initialize(new ECGenParameterSpec(curve));
		return g.generateKeyPair();
	}

	@BeforeAll
	public static void startServer() throws Exception {
		KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
		g.initialize(3072);
		rsa = g.generateKeyPair();
		ec256 = ec("secp256r1");
		ec384 = ec("secp384r1");
		ec521 = ec("secp521r1");
		sshd = SshServer.setUpDefaultServer();
		sshd.setHost("localhost");
		sshd.setPort(0);
		sshd.setKeyPairProvider(KeyPairProvider.wrap(rsa, ec256, ec384, ec521));
		sshd.setPasswordAuthenticator((user, password, session) -> "test".equals(user) && "test".equals(password));
		sshd.setCompressionFactories(java.util.Arrays.asList(org.apache.sshd.common.compression.BuiltinCompressions.delayedZlib,
				org.apache.sshd.common.compression.BuiltinCompressions.zlib, org.apache.sshd.common.compression.BuiltinCompressions.none));
		sshd.start();
		port = sshd.getPort();
	}

	@AfterAll
	public static void stopServer() throws Exception {
		if( sshd != null ) {
			sshd.stop(true);
		}
	}

	private static SshClient client(SshAlgorithms algorithms) {
		SshClient ret = new SshClient();
		ret.setHostKeyVerifier(HostKeyVerifiers.acceptAll());
		ret.setConnectTimeout(20000);
		if( algorithms != null ) {
			ret.setAlgorithms(algorithms);
		}
		return ret;
	}

	/** Connect with these algorithms, check what was negotiated, ask for ssh-userauth */
	private static ClientSession connect(SshClient client) throws Exception {
		ClientSession s = client.connectAndWait("localhost", port);
		assertTrue(s.isReady());
		assertTrue(s.isStrictKex(), "MINA supports strict key exchange");
		assertNotNull(s.getPeerVersion());
		s.requestService(SshConstants.SERVICE_USERAUTH).get(10, TimeUnit.SECONDS);
		return s;
	}

	@Test
	public void everyKeyExchange() throws Exception {
		for (String kex : SshAlgorithms.defaults().getKeyExchangeNames()) {
			if( kex.startsWith("mlkem") ) {
				// MINA has no post-quantum key exchange; OpenSSH covers it (OpenSshClientIT)
				continue;
			}
			try (SshClient c = client(SshAlgorithms.defaults().setKeyExchanges(kex))) {
				ClientSession s = connect(c);
				assertEquals(kex, s.getNegotiated().getKeyExchange());
				s.close();
			}
		}
	}

	@Test
	public void everyHostKeyAlgorithm() throws Exception {
		for (String alg : SshAlgorithms.defaults().getHostKeyAlgorithmNames()) {
			if( alg.equals("ssh-ed25519") ) {
				// MINA needs net.i2p.crypto:eddsa for Ed25519; OpenSSH and JSch cover it
				continue;
			}
			if( us.bringardner.parley.ssh.algorithms.SshCertificate.isCertificateType(SshAlgorithms.findSignature(alg).getKeyType()) ) {
				// Only offered by servers with host certificates (see CertificateTest)
				continue;
			}
			if( us.bringardner.parley.ssh.algorithms.SkPublicKey.isSkType(alg) ) {
				// Security keys are for users: no server has one as its host key
				continue;
			}
			try (SshClient c = client(SshAlgorithms.defaults().setHostKeyAlgorithms(alg))) {
				ClientSession s = connect(c);
				assertEquals(alg, s.getNegotiated().getHostKey());
				String type = SshPublicKeys.keyType(s.getServerHostKey());
				assertEquals(SshAlgorithms.findSignature(alg).getKeyType(), type);
				s.close();
			}
		}
	}

	@Test
	public void everyCipherAndMac() throws Exception {
		for (String cipher : SshAlgorithms.defaults().getCipherNames()) {
			for (String mac : SshAlgorithms.defaults().getMacNames()) {
				try (SshClient c = client(SshAlgorithms.defaults().setCiphers(cipher).setMacs(mac))) {
					ClientSession s = connect(c);
					assertEquals(cipher, s.getNegotiated().getCipherClientToServer());
					assertEquals(cipher, s.getNegotiated().getCipherServerToClient());
					if( SshAlgorithms.defaults().findCipher(cipher).create().isAead() ) {
						assertNull(s.getNegotiated().getMacClientToServer(), "AEAD: no MAC");
					} else {
						assertEquals(mac, s.getNegotiated().getMacClientToServer());
					}
					// Data in both directions under these keys: a re-key goes out and comes back
					s.rekey().get(10, TimeUnit.SECONDS);
					assertEquals(2, s.getKexCount());
					s.close();
				}
			}
		}
	}

	/** Many packets of all sizes, explicit and automatic re-keying, the stream stays intact */
	@Test
	public void rekeyUnderLoad() throws Exception {
		try (SshClient c = client(null)) {
			ClientSession s = c.connectAndWait("localhost", port);
			byte[] session = s.getSessionId();
			Random r = new Random(5);
			for (int i = 0; i < 3; i++) {
				s.rekey().get(10, TimeUnit.SECONDS);
			}
			assertEquals(4, s.getKexCount());
			assertArrayEquals(session, s.getSessionId(), "the session id is the first exchange hash");

			// Re-key every 256 KB: not before the login (OpenSSH refuses that)...
			s.setRekeyBytes(256*1024);
			for (int i = 0; i < 100; i++) {
				s.send(SshBuffer.message(SshConstants.SSH_MSG_IGNORE).putString(new byte[10000]));
			}
			s.authenticateAndWait("test", new PasswordAuth("test"));
			assertEquals(4, s.getKexCount(), "no automatic re-key before the login");

			// ...after it, while about 2.5 MB of IGNORE packets flow (packets sent during a key
			// exchange wait and go out together after it, so not one re-key per 256 KB)
			for (int i = 0; i < 1000; i++) {
				byte[] junk = new byte[r.nextInt(i % 50 == 0 ? 30000 : 4000)];
				r.nextBytes(junk);
				s.send(SshBuffer.message(SshConstants.SSH_MSG_IGNORE).putString(junk));
			}
			s.rekey().get(20, TimeUnit.SECONDS);
			//  How many re-keys the load causes depends on how many packets queue during each exchange, so on
			//  timing: usually 6 to 8 or more, depending on the machine. One automatic re-key, after the 4 exchanges
			//  of the login and with the explicit one above, proves the feature.
			assertTrue(s.getKexCount() >= 6, "automatic re-keys: "+s.getKexCount());
			assertTrue(s.isOpen());
			s.close();
		}
	}

	@Test
	public void untrustedHostKeyIsRefused() throws Exception {
		try (SshClient c = client(null)) {
			c.setHostKeyVerifier(HostKeyVerifiers.only(ec("secp256r1").getPublic()));
			SshException e = assertThrows(SshException.class, () -> c.connectAndWait("localhost", port));
			assertEquals(SshConstants.SSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE, e.getReason());
		}
	}

	/** The client asks for the key type it already knows (ECDSA first by default, RSA here) */
	@Test
	public void knownKeyTypeIsPreferred() throws Exception {
		try (SshClient c = client(null)) {
			c.setHostKeyVerifier(HostKeyVerifiers.only(rsa.getPublic()));
			ClientSession s = c.connectAndWait("localhost", port);
			assertEquals("rsa-sha2-512", s.getNegotiated().getHostKey());
			s.close();
		}
	}

	@ErrorsExpected
	@Test
	public void knownHostsFile() throws Exception {
		File f = new File(dir, "known_hosts");
		try (SshClient c = client(null)) {
			c.setHostKeyVerifier(new KnownHosts(fs(f)));
			assertThrows(SshException.class, () -> c.connectAndWait("localhost", port), "unknown host, REJECT");

			c.setHostKeyVerifier(new KnownHosts(fs(f)).setPolicy(KnownHosts.Policy.ACCEPT_NEW));
			c.connectAndWait("localhost", port).close();

			// Now known: trusted with the default policy
			c.setHostKeyVerifier(new KnownHosts(fs(f)));
			ClientSession s = connect(c);
			assertEquals(KnownHosts.Result.TRUSTED, new KnownHosts(fs(f)).check("localhost", port, s.getServerHostKey()));
			s.close();
		}
	}

	@Test
	public void compressionWithMina() throws Exception {
		for (String comp : new String[] {"zlib@openssh.com", "zlib"}) {
			try (SshClient c = client(SshAlgorithms.defaults().setCompressions(comp))) {
				ClientSession s = c.connectAndWait("localhost", port);
				assertEquals(comp, s.getNegotiated().getCompressionServerToClient());
				s.authenticateAndWait("test", new PasswordAuth("test"));
				Thread.sleep(50);
				assertTrue(s.isCompressing()[0] && s.isCompressing()[1], comp);
				for (int i = 0; i < 200; i++) {
					s.send(SshBuffer.message(SshConstants.SSH_MSG_IGNORE).putString(new byte[20000]));
				}
				s.rekey().get(10, TimeUnit.SECONDS);
				assertTrue(s.isOpen());
				s.close();
			}
		}
	}
}
