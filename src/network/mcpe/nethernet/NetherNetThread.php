<?php

/*
 *
 *  ____            _        _   __  __ _                  __  __ ____
 * |  _ \ ___   ___| | _____| |_|  \/  (_)_ __   ___      |  \/  |  _ \
 * | |_) / _ \ / __| |/ / _ \ __| |\/| | | '_ \ / _ \_____| |\/| | |_) |
 * |  __/ (_) | (__|   <  __/ |_| |  | | | | | | |  __/_____| |  | |  __/
 * |_|   \___/ \___|_|\_\___|\__|_|  |_|_|_| |_|\___|     |_|  |_|_|
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * @author PocketMine Team
 * @link http://www.pocketmine.net/
 *
 *
 */

declare(strict_types=1);

namespace pocketmine\network\mcpe\nethernet;

use pmmp\webrtc\IceServer;
use pocketmine\nethernet\identity\AssertionIdentityVerifier;
use pocketmine\nethernet\identity\SelfSignedIdentityProvider;
use pocketmine\nethernet\identity\ServerIdentity;
use pocketmine\nethernet\info\MutableServerInfoProvider;
use pocketmine\nethernet\info\ServerInfoCodec;
use pocketmine\nethernet\NetherNetException;
use pocketmine\nethernet\server\NetherNetServer;
use pocketmine\nethernet\server\ServerConfiguration;
use pocketmine\nethernet\server\ServerState;
use pocketmine\nethernet\signaling\http\HttpSignaling;
use pocketmine\nethernet\signaling\http\ReverseProxy;
use pocketmine\nethernet\signaling\http\TlsConfiguration;
use pocketmine\nethernet\signaling\lan\LanSignaling;
use pocketmine\nethernet\signaling\SignalingException;
use pocketmine\nethernet\transport\webrtc\WebRtcTransportFactory;
use pocketmine\nethernet\utils\InternetAddress;
use pocketmine\network\NetworkInterfaceStartException;
use pocketmine\snooze\SleeperNotifier;
use pocketmine\thread\Thread;
use pocketmine\utils\BinaryStream;
use pocketmine\utils\Utils;
use function array_values;
use function count;
use function get_debug_type;
use function is_array;
use function is_string;
use function microtime;
use function str_contains;
use function time_sleep_until;
use const PTHREADS_INHERIT_NONE;

final class NetherNetThread extends Thread{
	private const TPS = 100;
	private const TICK_DURATION = 1 / self::TPS;
	private const SHUTDOWN_DRAIN_TIMEOUT = 3.0;
	/** @var \ThreadedLogger */
	protected $logger;
	/** @var \Threaded */
	protected $mainToThread;
	/** @var \Threaded */
	protected $threadToMain;
	/** @var string */
	protected $ip;
	/** @var int */
	protected $port;
	/** @var string */
	protected $identityPem;
	/** @var string|null */
	protected $tlsCertFile;
	/** @var string|null */
	protected $tlsKeyFile;
	/** @var int */
	protected $maxMtu;
	/** @var int */
	protected $networkId;
	/** @var bool */
	protected $allowAnonymous;
	/** @var SleeperNotifier */
	protected $sleeperNotifier;
	/** @var NetherNetIceConfiguration */
	protected $iceConfig;
	/** @var \Threaded|null */
	protected $reverseProxyNetworks;
	/** @var int */
	protected $ticks = 0;
	/** @var int */
	protected $consumedBytes = 0;
	/** @var bool */
	protected $ready = false;
	/** @var string|null */
	protected $startupError = null;
	/** @var string|null */
	protected $failure = null;

	public function __construct(
		\ThreadedLogger $logger,
		\Threaded $mainToThread,
		\Threaded $threadToMain,
		string $ip,
		int $port,
		string $identityPem,
		?string $tlsCertFile,
		?string $tlsKeyFile,
		int $maxMtu,
		int $networkId,
		bool $allowAnonymous,
		NetherNetIceConfiguration $iceConfig,
		?\Threaded $reverseProxyNetworks,
		SleeperNotifier $sleeperNotifier
	){
		$this->logger = $logger;
		$this->mainToThread = $mainToThread;
		$this->threadToMain = $threadToMain;
		$this->ip = $ip;
		$this->port = $port;
		$this->identityPem = $identityPem;
		$this->tlsCertFile = $tlsCertFile;
		$this->tlsKeyFile = $tlsKeyFile;
		$this->maxMtu = $maxMtu;
		$this->networkId = $networkId;
		$this->allowAnonymous = $allowAnonymous;
		$this->iceConfig = $iceConfig;
		$this->reverseProxyNetworks = $reverseProxyNetworks;
		$this->sleeperNotifier = $sleeperNotifier;
	}

	/**
	 * @return \Threaded
	 */
	public static function parseReverseProxyNetworks(mixed $trustedIps) : \Threaded{
		if($trustedIps === null){
			$trustedIps = [];
		}elseif(!is_array($trustedIps)){
			throw new \InvalidArgumentException("Trusted IPs must be a list of addresses or CIDR blocks, got " . get_debug_type($trustedIps));
		}
		$networks = [];
		foreach(Utils::promoteKeys($trustedIps) as $index => $entry){
			if(!is_string($entry) || $entry === ""){
				throw new \InvalidArgumentException("Trusted IPs entry $index must be an address or CIDR block");
			}
			$networks[] = $entry;
		}
		//validate the networks before the thread starts, so that a bad entry fails early
		if(count($networks) > 0){
			/** @phpstan-var non-empty-list<string> $networks */
			new ReverseProxy(ReverseProxy::HEADER_FORWARDED_FOR, $networks);
		}

		$result = new \Threaded();
		foreach($networks as $network){
			$result[] = $network;
		}

		return $result;
	}

	public function setConsumedBytes(int $bytes) : void{
		$this->consumedBytes = $bytes;
	}

	/**
	 * @throws NetworkInterfaceStartException
	 */
	public function startAndWait(int $options = PTHREADS_INHERIT_NONE) : void{
		$this->start($options);
		$this->synchronized(function() : void{
			while(!$this->ready && !$this->isTerminated()){
				$this->wait();
			}
		});

		if($this->startupError !== null){
			throw new NetworkInterfaceStartException($this->startupError);
		}
	}

	protected function onRun() : void{
		try{
			$in = new NetherNetChannel($this->mainToThread);
			$out = new NetherNetChannel($this->threadToMain, $this->sleeperNotifier);
			$listener = new NetherNetSessionListener($out);
			$serverInfo = new MutableServerInfoProvider();

			try{
				$server = $this->createServer($listener, $serverInfo);
				$server->start();
			}catch(SignalingException|NetherNetException|\InvalidArgumentException $e){
				$this->markFailed($e->getMessage());

				return;
			}
			$this->markReady();

			try{
				while(!$this->isKilled){
					$start = microtime(true);
					$listener->setConsumedBytes($this->consumedBytes);
					$server->tick();
					$this->handleInbound($in, $server, $serverInfo);
					self::sleepUntilNextTick($start);
				}
				$this->handleInbound($in, $server, $serverInfo);

				$server->initiateShutdown();
				$deadline = microtime(true) + self::SHUTDOWN_DRAIN_TIMEOUT;
				while($server->getState() !== ServerState::STOPPED && microtime(true) < $deadline){
					$start = microtime(true);
					$server->tick();
					self::sleepUntilNextTick($start);
				}
			}finally{
				$server->shutdown();
			}
		}catch(\Throwable $e){
			$this->markFailed($e->getMessage());
			$this->logger->logException($e);
		}
	}

	/**
	 * @throws NetherNetException
	 * @throws \InvalidArgumentException
	 */
	private function createServer(NetherNetSessionListener $listener, MutableServerInfoProvider $serverInfo) : NetherNetServer{
		$iceServers = [];
		foreach($this->iceConfig->getServers() as $iceServer){
			$iceServers[] = $iceServer->isTurn()
				? IceServer::turn($iceServer->getHost(), $iceServer->getPort(), $iceServer->getUsername(), $iceServer->getPassword())
				: IceServer::stun($iceServer->getHost(), $iceServer->getPort());
		}

		$server = NetherNetServer::create(
			new ServerConfiguration(
				identityProvider: new SelfSignedIdentityProvider(ServerIdentity::fromPrivateKeyPem($this->identityPem)),
				logger: $this->logger,
				identityVerifier: new AssertionIdentityVerifier(allowAnonymous: $this->allowAnonymous),
				transportFactory: new WebRtcTransportFactory(
					iceServers: $iceServers,
					portRangeBegin: $this->iceConfig->getPortRangeBegin(),
					portRangeEnd: $this->iceConfig->getPortRangeEnd(),
					iceUdpMuxEnabled: $this->iceConfig->isUdpMux(),
					mtu: $this->maxMtu
				)
			),
			$listener
		);

		$tls = $this->tlsCertFile !== null && $this->tlsKeyFile !== null
			? new TlsConfiguration($this->tlsCertFile, $this->tlsKeyFile)
			: null;
		$reverseProxy = null;
		if($this->reverseProxyNetworks !== null){
			/** @phpstan-var list<string> $networks */
			$networks = array_values((array) $this->reverseProxyNetworks);
			if(count($networks) > 0){
				/** @phpstan-var non-empty-list<string> $networks */
				$reverseProxy = new ReverseProxy(ReverseProxy::HEADER_FORWARDED_FOR, $networks);
			}
		}

		$server->addSignaling(new HttpSignaling(
			new InternetAddress($this->ip, $this->port, str_contains($this->ip, ":") ? 6 : 4),
			tls: $tls,
			infoProvider: $serverInfo,
			reverseProxy: $reverseProxy
		));
		$server->addSignaling(new LanSignaling($serverInfo, $this->networkId), optional: true);

		return $server;
	}

	private function handleInbound(NetherNetChannel $in, NetherNetServer $server, MutableServerInfoProvider $serverInfo) : void{
		while(($message = $in->read()) !== null){
			$reader = new BinaryStream($message);
			$type = $reader->getByte();
			if($type === NetherNetIpc::M2T_SET_SERVER_INFO){
				$encoded = self::readRemaining($reader);
				if($encoded !== ""){
					try{
						$serverInfo->setServerInfo(ServerInfoCodec::decode($encoded));
					}catch(\Throwable $e){
						$this->logger->warning("Invalid NetherNet server info: " . $e->getMessage());
					}
				}
				continue;
			}

			if($type === NetherNetIpc::M2T_BLOCK_ADDRESS){
				$address = $reader->get($reader->getUnsignedVarInt());
				$server->blockAddress($address, $reader->getVarInt());
				continue;
			}

			if($type === NetherNetIpc::M2T_UNBLOCK_ADDRESS){
				$server->unblockAddress($reader->get($reader->getUnsignedVarInt()));
				continue;
			}

			$sessionId = $reader->getUnsignedVarInt();
			if($type === NetherNetIpc::M2T_CLOSE_SESSION){
				$server->closeSession($sessionId);
				continue;
			}
			if($type !== NetherNetIpc::M2T_SEND){
				throw new \UnexpectedValueException("Unknown NetherNet IPC message type $type");
			}

			$reader->getUnsignedVarInt();
			$server->sendPacket($sessionId, self::readRemaining($reader));
		}
	}

	private static function readRemaining(BinaryStream $stream) : string{
		return $stream->feof() ? "" : $stream->getRemaining();
	}

	private static function sleepUntilNextTick(float $start) : void{
		if(microtime(true) - $start < self::TICK_DURATION){
			@time_sleep_until($start + self::TICK_DURATION);
		}
	}

	private function markReady() : void{
		$this->synchronized(function() : void{
			$this->ready = true;
			$this->notify();
		});
	}

	private function markFailed(string $message) : void{
		$this->synchronized(function() use ($message) : void{
			if(!$this->ready){
				$this->startupError = $message;
				$this->ready = true;
				$this->notify();
			}else{
				$this->failure = $message;
			}
		});
	}

	public function getFailure() : ?string{
		$failure = $this->synchronized(fn() => $this->failure);

		return is_string($failure) ? $failure : null;
	}

	public function getThreadName() : string{
		return "NetherNet";
	}
}
