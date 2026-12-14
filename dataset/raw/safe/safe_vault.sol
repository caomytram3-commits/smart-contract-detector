contract SafeVault { mapping(address => uint) balances; function withdraw(uint a) public { require(balances[msg.sender] >= a); balances[msg.sender] -= a; msg.sender.call{value: a}(''); } }
