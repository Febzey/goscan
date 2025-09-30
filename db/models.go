package db

type IPRange struct {
	ID          int64
	CIDR        string
	AssignedTo  *int
	AssignedAt  *string
	CompletedAt *string
}

type IPAddress struct {
	ID        int64
	Address   string
	Hostname  *string
	OpenPorts *string
	OS        *string
	LastSeen  *string
}
