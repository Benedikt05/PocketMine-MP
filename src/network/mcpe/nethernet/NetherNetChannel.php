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

use pocketmine\snooze\SleeperNotifier;
use function count;
use function is_string;
use function strlen;

final class NetherNetChannel{

	private int $totalBytes = 0;

	public function __construct(
		private \Threaded $buffer,
		private ?SleeperNotifier $notifier = null
	){}

	public function read() : ?string{
		$message = $this->buffer->shift();
		if(!is_string($message)){
			return null;
		}
		$this->totalBytes += strlen($message);

		return $message;
	}

	public function write(string $message) : void{
		$this->totalBytes += strlen($message);
		$this->buffer[] = $message;
		$this->notifier?->wakeupSleeper();
	}

	public function count() : int{
		return count($this->buffer);
	}

	public function getTotalBytes() : int{
		return $this->totalBytes;
	}
}
