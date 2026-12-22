package pex

// Stop waits for the final address-book write before the node may exit.
// BaseService.Stop closes Quit only after OnStop returns, so waiting inside
// OnStop would deadlock the writer.
func (a *addrBook) Stop() error {
	if err := a.BaseService.Stop(); err != nil {
		return err
	}
	a.Wait()
	return nil
}
